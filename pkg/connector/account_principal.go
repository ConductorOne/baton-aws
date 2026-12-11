package connector

import (
	"context"
	"fmt"

	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	resourceSdk "github.com/conductorone/baton-sdk/pkg/types/resource"
)

// accountPrincipalResourceType lists the AWS accounts that role trust policies
// name as :root or as a bare account ID. It emits a resource only for an account
// that a trust policy names, not one for each account of the sync. It calls
// sts:GetCallerIdentity and, in Organizations mode, organizations:ListAccounts.
// Both are in the setup policies, so it needs no new permission. The grants to
// the roles live on the role resource type.
type accountPrincipalResourceType struct {
	resourceType *v2.ResourceType
	scan         *trustScanSource
}

func accountPrincipalBuilder(scan *trustScanSource) *accountPrincipalResourceType {
	return &accountPrincipalResourceType{resourceType: resourceTypeAccountPrincipal, scan: scan}
}

func (o *accountPrincipalResourceType) ResourceType(_ context.Context) *v2.ResourceType {
	return o.resourceType
}

func (o *accountPrincipalResourceType) List(ctx context.Context, parentId *v2.ResourceId, opts resourceSdk.SyncOpAttrs) ([]*v2.Resource, *resourceSdk.SyncOpResults, error) {
	if parentId != nil {
		return nil, nil, nil
	}
	result, next, err := o.scan.page(ctx, opts.Session, opts.PageToken.Token)
	if err != nil {
		return nil, nil, err
	}
	rv, err := accountPrincipalResources(result.accountPrincipals)
	if err != nil {
		return nil, nil, err
	}
	if next == "" {
		return rv, nil, nil
	}
	return rv, &resourceSdk.SyncOpResults{NextPageToken: next}, nil
}

// accountPrincipalDisplayName names an account principal. A synced account gets
// "<name> (root)", an external account gets "<name> (external)". The label is
// the account ID when no name is known, so the same helper serves both cases.
func accountPrincipalDisplayName(name, accountID string, synced bool) string {
	label := name
	if label == "" {
		label = accountID
	}
	if synced {
		return label + " (root)"
	}
	return label + " (external)"
}

// accountPrincipalResources builds one system user for each account principal.
// The login is the root ARN. The user has no email.
func accountPrincipalResources(principals []scannedAccountPrincipal) ([]*v2.Resource, error) {
	rv := make([]*v2.Resource, 0, len(principals))
	for _, p := range principals {
		profile := map[string]interface{}{
			"aws_account_id":     p.accountID,
			"aws_principal_kind": "root",
			"aws_account_synced": p.synced,
		}
		if p.name != "" {
			profile["aws_account_name"] = p.name
		}
		userOpts := []resourceSdk.UserTraitOption{
			resourceSdk.WithAccountType(v2.UserTrait_ACCOUNT_TYPE_SYSTEM),
			resourceSdk.WithUserLogin(p.id),
		}
		opts := []resourceSdk.ResourceOption{
			resourceSdk.WithResourceStatus(v2.Status_RESOURCE_STATUS_ENABLED, ""),
			resourceSdk.WithResourceProfile(profile),
		}
		if p.parentType != nil {
			parent, err := resourceSdk.NewResourceID(p.parentType, p.accountID)
			if err != nil {
				return nil, fmt.Errorf("baton-aws: failed to build parent of account principal %q: %w", p.id, err)
			}
			opts = append(opts, resourceSdk.WithParentResourceID(parent))
		}
		r, err := resourceSdk.NewUserResource(
			accountPrincipalDisplayName(p.name, p.accountID, p.synced),
			resourceTypeAccountPrincipal, p.id, userOpts, opts...,
		)
		if err != nil {
			return nil, fmt.Errorf("baton-aws: failed to build account principal %q: %w", p.id, err)
		}
		rv = append(rv, r)
	}
	return rv, nil
}

func (o *accountPrincipalResourceType) Entitlements(_ context.Context, _ *v2.Resource, _ resourceSdk.SyncOpAttrs) ([]*v2.Entitlement, *resourceSdk.SyncOpResults, error) {
	return nil, nil, nil
}

func (o *accountPrincipalResourceType) Grants(_ context.Context, _ *v2.Resource, _ resourceSdk.SyncOpAttrs) ([]*v2.Grant, *resourceSdk.SyncOpResults, error) {
	return nil, nil, nil
}
