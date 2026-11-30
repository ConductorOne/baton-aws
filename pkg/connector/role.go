package connector

import (
	"context"
	"fmt"
	"path"
	"sort"
	"strings"

	awsSdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamTypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/conductorone/baton-aws/internal/awspolicy"
	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	"github.com/conductorone/baton-sdk/pkg/annotations"
	"github.com/conductorone/baton-sdk/pkg/pagination"
	entitlementSdk "github.com/conductorone/baton-sdk/pkg/types/entitlement"
	resourceSdk "github.com/conductorone/baton-sdk/pkg/types/resource"
	"github.com/grpc-ecosystem/go-grpc-middleware/logging/zap/ctxzap"
	"go.uber.org/zap"
)

const (
	roleAssignmentEntitlement          = "assignment"
	roleMaxSessionDurationProfileField = "aws_max_session_duration_seconds"
	roleTrustPolicyProfileField        = "trust_policy_document"
)

type roleResourceType struct {
	resourceType        *v2.ResourceType
	iamClient           *iam.Client
	awsClientFactory    *AWSClientFactory
	syncIAMPolicyGrants bool

	// syncResourceTags gates the per-role iam:ListRoleTags call. See tags.go.
	syncResourceTags bool

	// skips adds up skipped trust principals for each sync, for the log.
	skips *syncSkips
}

// trustGrantContext builds the grantsForTrust input. The synced accounts come
// from the session store. When the set is unknown (store read error, no store,
// or a targeted sync that runs Grants before any List), the D2 filter is off
// for the role: every role and user principal counts as synced, as before D2.
func (o *roleResourceType) trustGrantContext(ctx context.Context, opts resourceSdk.SyncOpAttrs, roleAccountID string, tp trustPrincipals) trustGrantContext {
	synced, ready := loadSyncedAccounts(ctx, opts.Session, o.skips.forSync(opts.SyncID).storeFailure, trustPrincipalAccounts(tp))
	if !ready && o.skips.forSync(opts.SyncID).firstFallback() {
		ctxzap.Extract(ctx).Info("baton-aws: synced accounts are not known, unsynced-account trust principals are not filtered in this sync",
			zap.String("role_account_id", roleAccountID),
		)
	}
	return trustGrantContext{roleAccountID: roleAccountID, syncedAccounts: synced, filterOff: !ready}
}

func (o *roleResourceType) ResourceType(_ context.Context) *v2.ResourceType {
	return o.resourceType
}

func (o *roleResourceType) List(ctx context.Context, parentId *v2.ResourceId, opts resourceSdk.SyncOpAttrs) ([]*v2.Resource, *resourceSdk.SyncOpResults, error) {
	bag := &pagination.Bag{}
	err := bag.Unmarshal(opts.PageToken.Token)
	if err != nil {
		return nil, nil, err
	}

	if bag.Current() == nil {
		bag.Push(pagination.PageState{
			ResourceTypeID: resourceTypeRole.Id,
		})
	}

	listRolesInput := &iam.ListRolesInput{}
	if bag.PageToken() != "" {
		listRolesInput.Marker = awsSdk.String(bag.PageToken())
	}

	iamClient := o.iamClient
	if parentId != nil {
		iamClient, err = o.awsClientFactory.GetIAMClient(ctx, parentId.Resource)
		if err != nil {
			return nil, nil, fmt.Errorf("baton-aws: GetIAMClient failed: %w", err)
		}
	}

	resp, err := iamClient.ListRoles(ctx, listRolesInput)
	if err != nil {
		return nil, nil, wrapAWSError(fmt.Errorf("baton-aws: iam.ListRoles failed: %w", err))
	}

	rv := make([]*v2.Resource, 0, len(resp.Roles))
	// Write the accounts whose roles this sync reads to the session store.
	// role.Grants reads them (loadSyncedAccounts) to drop trust principals in
	// accounts that are not synced, because those principals are not in the sync.
	// The account of a role ARN covers the caller's own account, which has no
	// parent resource.
	accountIDs := make([]string, 0, 1)
	if parentId != nil {
		accountIDs = append(accountIDs, parentId.Resource)
	}
	for _, role := range resp.Roles {
		if acct, ok := arnAccountID(awsSdk.ToString(role.Arn)); ok {
			accountIDs = append(accountIDs, acct)
		}
	}
	rememberSyncedAccounts(ctx, opts.Session, o.skips.forSync(opts.SyncID).storeFailure, accountIDs...)
	for _, role := range resp.Roles {
		annos := &v2.V1Identifier{
			Id: awsSdk.ToString(role.Arn),
		}
		profile := roleProfile(ctx, role)

		// ListRoles always returns an empty Tags slice, so the aws_tags set by
		// roleProfile is a placeholder. Only a per-role iam:ListRoleTags call
		// yields real tags; see tags.go.
		if o.syncResourceTags {
			tags, err := fetchIAMRoleTags(ctx, iamClient, awsSdk.ToString(role.RoleName))
			if err != nil {
				return nil, nil, err
			}
			profile[tagsProfileField] = tags
		}

		nhiType, nhiDetail := classifyRoleNHI(ctx, role)
		roleResource, err := resourceSdk.NewRoleResource(
			awsSdk.ToString(role.RoleName),
			resourceTypeRole,
			awsSdk.ToString(role.Arn),
			nil,
			resourceSdk.WithResourceProfile(profile),
			resourceSdk.WithAnnotation(annos),
			resourceSdk.WithAnnotation(childResourceTypeInlinePolicy),
			resourceSdk.WithParentResourceID(parentId),
			resourceSdk.WithNHIType(nhiType, nhiDetail),
		)
		if err != nil {
			return nil, nil, err
		}
		rv = append(rv, roleResource)
	}

	if !resp.IsTruncated {
		return rv, nil, nil
	}

	if resp.Marker != nil {
		token, err := bag.NextToken(*resp.Marker)
		if err != nil {
			return rv, nil, err
		}
		return rv, &resourceSdk.SyncOpResults{NextPageToken: token}, nil
	}

	return rv, nil, nil
}

func (o *roleResourceType) Entitlements(_ context.Context, resource *v2.Resource, _ resourceSdk.SyncOpAttrs) ([]*v2.Entitlement, *resourceSdk.SyncOpResults, error) {
	var annos annotations.Annotations
	annos.Update(&v2.V1Identifier{
		Id: V1MembershipEntitlementID(resource.Id),
	})
	member := entitlementSdk.NewAssignmentEntitlement(resource, roleAssignmentEntitlement, entitlementSdk.WithGrantableTo(
		roleAssignmentGrantableTo...,
	))
	member.Description = fmt.Sprintf("Can assume the %s role in AWS", resource.DisplayName)
	member.Annotations = annos
	member.DisplayName = fmt.Sprintf("%s Role", resource.DisplayName)
	return []*v2.Entitlement{member}, nil, nil
}

func (o *roleResourceType) Grants(
	ctx context.Context,
	resource *v2.Resource,
	opts resourceSdk.SyncOpAttrs,
) ([]*v2.Grant, *resourceSdk.SyncOpResults, error) {
	if resource == nil || resource.Id == nil || resource.Id.Resource == "" {
		return nil, nil, fmt.Errorf("invalid role resource: missing resource id")
	}
	l := ctxzap.Extract(ctx)

	bag := &pagination.Bag{}
	if err := bag.Unmarshal(opts.PageToken.Token); err != nil {
		return nil, nil, err
	}

	iamClient := o.iamClient
	if resource.ParentResourceId != nil {
		var err error
		iamClient, err = o.awsClientFactory.GetIAMClient(ctx, resource.ParentResourceId.Resource)
		if err != nil {
			return nil, nil, fmt.Errorf("baton-aws: GetIAMClient failed: %w", err)
		}
	}
	if iamClient == nil {
		return nil, nil, fmt.Errorf("no iam client available")
	}

	parsedARN, err := arn.Parse(resource.Id.Resource)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid role ARN: %w", err)
	}

	roleName := path.Base(parsedARN.Resource)
	if roleName == "" || roleName == "/" || roleName == "." {
		return nil, nil, fmt.Errorf("invalid role resource in ARN: %s", resource.Id.Resource)
	}

	var grants []*v2.Grant
	if opts.PageToken.Token == "" {
		roleResp, err := iamClient.GetRole(ctx, &iam.GetRoleInput{
			RoleName: awsSdk.String(roleName),
		})
		if err != nil {
			l.Warn("baton-aws: failed to get role details, skipping grants for this role",
				zap.String("role_name", roleName),
				zap.Error(err),
			)
			return nil, nil, nil
		}

		if roleResp == nil || roleResp.Role == nil {
			l.Warn("baton-aws: GetRole returned empty role", zap.String("role_name", roleName))
			return nil, nil, nil
		}

		if roleResp.Role.AssumeRolePolicyDocument != nil {
			tp, err := extractTrustPrincipalsByKind(
				awsSdk.ToString(roleResp.Role.AssumeRolePolicyDocument),
			)
			if err != nil {
				l.Warn("baton-aws: failed to parse trust policy, skipping grants for this role",
					zap.String("role_name", roleName),
					zap.String("role_arn", resource.Id.Resource),
					zap.Error(err),
				)
			} else {
				trustCtx := o.trustGrantContext(ctx, opts, parsedARN.AccountID, tp)
				trustGrants, skips := grantsForTrust(resource, tp, trustCtx)
				grants = append(grants, trustGrants...)
				if skips.total() > 0 {
					l.Debug("baton-aws: skipped trust principals for role",
						zap.String("role_arn", resource.Id.Resource),
						zap.Int(skipNotSyncedAccount, skips.NotSyncedAccount),
						zap.Int(skipWildcard, skips.Wildcard),
						zap.Int(skipUnsupported, skips.Unsupported),
					)
				}
				o.skips.forSync(opts.SyncID).record(ctx, skips)
			}
		}
	}

	// The attached-policy lookup emits cross-type iam_policy "attached" grants (a sync
	// optimization on top of AWS API responses already fetched here). If iam_policy isn't
	// being synced, skip this portion; the same-type trust-policy-principal grants above
	// must still be emitted regardless.
	if o.syncIAMPolicyGrants {
		policyGrants, nextMarker, err := listAttachedRolePolicyGrants(ctx, iamClient, roleName, resource.Id, bag.PageToken())
		if err != nil {
			if isAccessDeniedError(err) {
				l.Warn("baton-aws: access denied listing attached role policies, skipping managed policy grants for this role",
					zap.String("role_name", roleName),
					zap.Error(err),
				)
			} else {
				return nil, nil, err
			}
		} else {
			grants = append(grants, policyGrants...)
			if nextMarker != "" {
				token, err := bag.NextToken(nextMarker)
				if err != nil {
					return nil, nil, err
				}
				return grants, &resourceSdk.SyncOpResults{NextPageToken: token}, nil
			}
		}
	}

	return grants, nil, nil
}

func iamRoleBuilder(iamClient *iam.Client, awsClientFactory *AWSClientFactory, syncIAMPolicyGrants bool, syncResourceTags bool, skips *syncSkips) *roleResourceType {
	// A nil tracker gets its own; the connector passes one shared with the IAM user builder.
	if skips == nil {
		skips = &syncSkips{}
	}
	return &roleResourceType{
		resourceType:        resourceTypeRole,
		iamClient:           iamClient,
		awsClientFactory:    awsClientFactory,
		syncIAMPolicyGrants: syncIAMPolicyGrants,
		syncResourceTags:    syncResourceTags,
		skips:               skips,
	}
}

func roleTagsToMap(r iamTypes.Role) map[string]interface{} {
	rv := make(map[string]interface{})
	for _, tag := range r.Tags {
		rv[awsSdk.ToString(tag.Key)] = awsSdk.ToString(tag.Value)
	}
	return rv
}

func roleProfile(ctx context.Context, role iamTypes.Role) map[string]interface{} {
	profile := make(map[string]interface{})
	profile["aws_arn"] = awsSdk.ToString(role.Arn)
	profile["aws_path"] = awsSdk.ToString(role.Path)
	profile[tagsProfileField] = roleTagsToMap(role)
	profile["aws_role_name"] = awsSdk.ToString(role.RoleName)
	profile["aws_role_description"] = awsSdk.ToString(role.Description)
	// MaxSessionDuration is an IAM-owned role setting returned by ListRoles.
	// Keep it distinct from any product-requested TTL or issuance topology.
	if role.MaxSessionDuration != nil {
		profile[roleMaxSessionDurationProfileField] = awsSdk.ToInt32(role.MaxSessionDuration)
	}
	if role.AssumeRolePolicyDocument != nil {
		document, err := awspolicy.DecodePolicyDocument(awsSdk.ToString(role.AssumeRolePolicyDocument))
		if err != nil {
			ctxzap.Extract(ctx).Warn("baton-aws: failed to decode role trust policy, omitting it from the role profile",
				zap.String("role_arn", awsSdk.ToString(role.Arn)),
				zap.Error(err),
			)
		} else if document != "" {
			profile[roleTrustPolicyProfileField] = document
		}
	}

	return profile
}

// classifyRoleNHI derives the NHI type and axis-2 detail string for an IAM role
// (detail per the NHI RFC §2.8 convention "<platform>.<object>[.<purpose>]",
// dotted lowercase). The trust policy and path are already returned inline by
// ListRoles, so classification happens at sync time without an extra API call.
//
// AWS service-linked roles are custodied by AWS — the org doesn't control the
// trust policy — so they map to MANAGED_IDENTITY (D-366). Every other role is an
// org-controlled ASSUMABLE_ROLE, classified by its trust principals:
//   - trusted by an AWS service principal                -> aws.role.<service> (e.g. aws.role.lambda)
//   - trusted by a federated provider                    -> aws.role.oidc | aws.role.saml | aws.role.federated
//   - trusted by an AWS principal in a different account  -> aws.role.cross_account
//   - otherwise                                          -> aws.role
func classifyRoleNHI(ctx context.Context, role iamTypes.Role) (v2.NonHumanIdentityTrait_NhiType, string) {
	const base = "aws.role"

	if isServiceLinkedRole(role) {
		return v2.NonHumanIdentityTrait_NHI_TYPE_MANAGED_IDENTITY, "aws.service_linked_role"
	}

	if role.AssumeRolePolicyDocument == nil {
		return v2.NonHumanIdentityTrait_NHI_TYPE_ASSUMABLE_ROLE, base
	}

	tp, err := extractTrustPrincipalsByKind(awsSdk.ToString(role.AssumeRolePolicyDocument))
	if err != nil {
		ctxzap.Extract(ctx).Debug("baton-aws: failed to parse trust policy for NHI classification",
			zap.String("role_arn", awsSdk.ToString(role.Arn)),
			zap.Error(err),
		)
		return v2.NonHumanIdentityTrait_NHI_TYPE_ASSUMABLE_ROLE, base
	}

	if svc := serviceTrustDetail(tp.service); svc != "" {
		return v2.NonHumanIdentityTrait_NHI_TYPE_ASSUMABLE_ROLE, base + "." + svc
	}

	if fed := federatedTrustDetail(tp.federated); fed != "" {
		return v2.NonHumanIdentityTrait_NHI_TYPE_ASSUMABLE_ROLE, base + "." + fed
	}

	if roleAccountID, ok := arnAccountID(awsSdk.ToString(role.Arn)); ok && isCrossAccountTrust(roleAccountID, tp.aws) {
		return v2.NonHumanIdentityTrait_NHI_TYPE_ASSUMABLE_ROLE, base + ".cross_account"
	}

	return v2.NonHumanIdentityTrait_NHI_TYPE_ASSUMABLE_ROLE, base
}

// isServiceLinkedRole reports whether an IAM role is AWS service-linked.
// AWS always sets the path /aws-service-role/ on SLRs — this is the only
// authoritative signal (per IAM docs ARN format arn:aws:iam::*:role/aws-service-role/*).
func isServiceLinkedRole(role iamTypes.Role) bool {
	return strings.HasPrefix(awsSdk.ToString(role.Path), "/aws-service-role/")
}

// serviceTrustDetail returns the short service name (e.g. "lambda", "ec2",
// "ecs_tasks") for the lexicographically-smallest AWS service principal so the
// result is deterministic across syncs, or "" if there are none.
func serviceTrustDetail(services []string) string {
	short := make([]string, 0, len(services))
	for _, s := range services {
		name, _, _ := strings.Cut(s, ".") // "lambda.amazonaws.com" -> "lambda"
		name = strings.ToLower(strings.ReplaceAll(name, "-", "_"))
		if name != "" {
			short = append(short, name)
		}
	}
	if len(short) == 0 {
		return ""
	}
	sort.Strings(short)
	return short[0]
}

// federatedTrustDetail classifies a federated trust principal by its provider
// ARN (arn:aws:iam::<acct>:oidc-provider/... or :saml-provider/...).
func federatedTrustDetail(federated []string) string {
	if len(federated) == 0 {
		return ""
	}
	for _, f := range federated {
		switch {
		case strings.Contains(f, ":oidc-provider/"):
			return "oidc"
		case strings.Contains(f, ":saml-provider/"):
			return "saml"
		}
	}
	return "federated"
}

// isCrossAccountTrust reports whether any AWS trust principal belongs to an
// account other than the role's own.
func isCrossAccountTrust(roleAccountID string, awsPrincipals []string) bool {
	for _, p := range awsPrincipals {
		if acct, ok := arnAccountID(p); ok && acct != roleAccountID {
			return true
		}
	}
	return false
}

// arnAccountID extracts the account ID from an ARN, returning false if absent.
func arnAccountID(arnStr string) (string, bool) {
	id, err := AccountIdFromARN(arnStr)
	return id, err == nil && id != ""
}
