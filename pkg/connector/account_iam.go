package connector

import (
	"context"
	"fmt"

	awsSdk "github.com/aws/aws-sdk-go-v2/aws"
	awsOrgs "github.com/aws/aws-sdk-go-v2/service/organizations"
	"github.com/aws/aws-sdk-go-v2/service/organizations/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	"github.com/conductorone/baton-sdk/pkg/pagination"
	resourceSdk "github.com/conductorone/baton-sdk/pkg/types/resource"
	"github.com/conductorone/baton-sdk/pkg/types/sessions"
	"github.com/grpc-ecosystem/go-grpc-middleware/logging/zap/ctxzap"
	"go.uber.org/zap"
	"google.golang.org/protobuf/proto"
)

// accountIAMResourceType represents the IAM resources for an AWS account.
// Registered when AWS Organizations is enabled and Identity Center is off,
// or when both are on plus the cross-account IAM flag.
type accountIAMResourceType struct {
	resourceType     *v2.ResourceType
	orgClient        *awsOrgs.Client
	awsClientFactory *AWSClientFactory
	aws              *AWS
	syncSecrets      bool
}

func (o *accountIAMResourceType) ResourceType(_ context.Context) *v2.ResourceType {
	return o.resourceType
}

func (o *accountIAMResourceType) List(ctx context.Context, _ *v2.ResourceId, opts resourceSdk.SyncOpAttrs) ([]*v2.Resource, *resourceSdk.SyncOpResults, error) {
	bag := &pagination.Bag{}
	err := bag.Unmarshal(opts.PageToken.Token)
	if err != nil {
		return nil, nil, err
	}

	if bag.Current() == nil {
		bag.Push(pagination.PageState{
			ResourceTypeID: resourceTypeAccountIam.Id,
		})
	}

	listAccountsInput := &awsOrgs.ListAccountsInput{}
	if bag.PageToken() != "" {
		listAccountsInput.NextToken = awsSdk.String(bag.PageToken())
	}

	resp, err := o.orgClient.ListAccounts(ctx, listAccountsInput)
	if err != nil {
		return nil, nil, fmt.Errorf("baton-aws: listAccounts failed: %w", err)
	}

	stsClient, err := o.aws.getSTSClient(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("baton-aws: getSTSClient failed: %w", err)
	}

	identity, err := stsClient.GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		return nil, nil, wrapAWSError(fmt.Errorf("baton-aws: sts.GetCallerIdentity failed: %w", err))
	}

	rv := make([]*v2.Resource, 0)
	pageNames := make(map[string]string, len(resp.Accounts))
	for _, account := range resp.Accounts {
		childForIam, err := o.parseAssumeRole(ctx, opts.Session, identity, account)
		if err != nil {
			return nil, nil, err
		}

		accountID := awsSdk.ToString(account.Id)
		accountName := awsSdk.ToString(account.Name)
		pageNames[accountID] = accountName

		annos := &v2.V1Identifier{
			Id: accountID,
		}
		profile := accountProfile(ctx, account)

		if o.aws != nil && o.aws.syncResourceTags {
			tags, err := fetchAccountTags(ctx, o.orgClient, awsSdk.ToString(account.Id))
			if err != nil {
				return nil, nil, err
			}
			profile[tagsProfileField] = tags
		}

		userResource, err := resourceSdk.NewAppResource(
			accountName,
			resourceTypeAccountIam,
			accountID,
			nil,
			resourceSdk.WithResourceProfile(profile),
			resourceSdk.WithAnnotation(annos),
			resourceSdk.WithAnnotation(childForIam...),
		)
		if err != nil {
			return nil, nil, err
		}

		rv = append(rv, userResource)
	}

	rememberOrgAccountNames(ctx, opts.Session, pageNames)

	if resp.NextToken != nil {
		token, err := bag.NextToken(*resp.NextToken)
		if err != nil {
			return rv, nil, err
		}
		return rv, &resourceSdk.SyncOpResults{NextPageToken: token}, nil
	}

	return rv, nil, nil
}

func (o *accountIAMResourceType) Entitlements(ctx context.Context, resource *v2.Resource, _ resourceSdk.SyncOpAttrs) ([]*v2.Entitlement, *resourceSdk.SyncOpResults, error) {
	return nil, nil, nil
}

func (o *accountIAMResourceType) Grants(ctx context.Context, resource *v2.Resource, _ resourceSdk.SyncOpAttrs) ([]*v2.Grant, *resourceSdk.SyncOpResults, error) {
	return nil, nil, nil
}

func (o *accountIAMResourceType) parseAssumeRole(
	ctx context.Context,
	ss sessions.SessionStore,
	identity *sts.GetCallerIdentityOutput,
	account types.Account,
) ([]proto.Message, error) {
	l := ctxzap.Extract(ctx)

	if awsSdk.ToString(identity.Account) != awsSdk.ToString(account.Id) {
		accountID := awsSdk.ToString(account.Id)
		// The trust scan shares this decision: it reads the stored answer, so the
		// roles synced here and the principals the scan reads come from the same
		// accounts. With a nil store the decision is made and not stored.
		decision, err := readAccountAssume(ctx, ss, accountID)
		if err != nil {
			return nil, err
		}
		if decision == assumeSkip {
			l.Info("Skipping account in Organizations", zap.String("accountId", accountID),
				zap.String("reason", "the assume decision of this sync is skip"))
			return nil, nil
		}
		if decision == "" {
			_, assumeErr := o.awsClientFactory.GetIAMClient(ctx, accountID)
			switch {
			case assumeErr == nil:
				// If another caller stored skip first, it holds.
				decision, err = storeAccountAssume(ctx, ss, accountID, assumeOK)
				if err != nil {
					return nil, err
				}
				if decision == assumeSkip {
					l.Info("Skipping account in Organizations", zap.String("accountId", accountID),
						zap.String("reason", "the assume decision of this sync is skip"))
					return nil, nil
				}
			case ctx.Err() == nil && assumeErrorIsPermanentSkip(assumeErr):
				// An account is skipped for the sync only on AccessDenied or
				// RegionDisabledException. The decision is stored.
				decision, err = storeAccountAssume(ctx, ss, accountID, assumeSkip)
				if err != nil {
					return nil, err
				}
				if decision == assumeSkip {
					l.Info("Skipping account in Organizations", zap.String("accountId", accountID), zap.Error(assumeErr))
					return nil, nil
				}
			default:
				// Any other error skips the account for this listing only. Nothing is
				// stored, so the trust scan assumes again and retries.
				l.Info("Skipping account in Organizations", zap.String("accountId", accountID), zap.Error(assumeErr))
				return nil, nil
			}
		}

		childResourceTypes := []proto.Message{
			&v2.ChildResourceType{
				ResourceTypeId: resourceTypeIAMUser.Id,
			},
			&v2.ChildResourceType{
				ResourceTypeId: resourceTypeRole.Id,
			},
			&v2.ChildResourceType{
				ResourceTypeId: resourceTypeIAMGroup.Id,
			},
			&v2.ChildResourceType{
				ResourceTypeId: resourceTypeIAMPolicy.Id,
			},
		}
		if o.syncSecrets {
			childResourceTypes = append(childResourceTypes, &v2.ChildResourceType{
				ResourceTypeId: resourceTypeSecret.Id,
			})
		}
		return childResourceTypes, nil
	}

	return nil, nil
}

func accountIAMBuilder(
	orgClient *awsOrgs.Client,
	awsClientFactory *AWSClientFactory,
	aws *AWS,
	syncSecrets bool,
) *accountIAMResourceType {
	return &accountIAMResourceType{
		resourceType:     resourceTypeAccountIam,
		orgClient:        orgClient,
		awsClientFactory: awsClientFactory,
		aws:              aws,
		syncSecrets:      syncSecrets,
	}
}
