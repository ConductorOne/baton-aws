package connector

import (
	"context"
	"fmt"

	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	resourceSdk "github.com/conductorone/baton-sdk/pkg/types/resource"
)

// identityProviderResourceType lists the SAML and OIDC identity providers that
// role trust policies name. It reads no provider through the IAM API, so it needs
// no new permission. The grants to the roles live on the role resource type.
type identityProviderResourceType struct {
	resourceType *v2.ResourceType
	scan         *trustScanSource
}

func identityProviderBuilder(scan *trustScanSource) *identityProviderResourceType {
	return &identityProviderResourceType{resourceType: resourceTypeIdentityProvider, scan: scan}
}

func (o *identityProviderResourceType) ResourceType(_ context.Context) *v2.ResourceType {
	return o.resourceType
}

func (o *identityProviderResourceType) List(ctx context.Context, parentId *v2.ResourceId, opts resourceSdk.SyncOpAttrs) ([]*v2.Resource, *resourceSdk.SyncOpResults, error) {
	if parentId != nil {
		return nil, nil, nil
	}
	result, next, err := o.scan.page(ctx, opts.Session, opts.SyncID, o.resourceType.Id, opts.PageToken.Token)
	if err != nil {
		return nil, nil, err
	}
	rv, _, err := identityProviderResources(result.providers)
	if err != nil {
		return nil, nil, err
	}
	if next == "" {
		return rv, nil, nil
	}
	return rv, &resourceSdk.SyncOpResults{NextPageToken: next}, nil
}

func identityProviderResources(providers []scannedProvider) ([]*v2.Resource, *resourceSdk.SyncOpResults, error) {
	rv := make([]*v2.Resource, 0, len(providers))
	for _, p := range providers {
		profile := map[string]interface{}{
			"aws_provider_kind": p.kind,
			"aws_provider_name": p.name,
		}
		if p.arn != "" {
			profile["aws_provider_arn"] = p.arn
		}
		opts := []resourceSdk.ResourceOption{resourceSdk.WithResourceProfile(profile)}
		if p.parentType != nil {
			parent, err := resourceSdk.NewResourceID(p.parentType, p.parentAccountID)
			if err != nil {
				return nil, nil, fmt.Errorf("baton-aws: failed to build parent of identity provider %q: %w", p.id, err)
			}
			opts = append(opts, resourceSdk.WithParentResourceID(parent))
		}
		r, err := resourceSdk.NewAppResource(p.name, resourceTypeIdentityProvider, p.id, nil, opts...)
		if err != nil {
			return nil, nil, fmt.Errorf("baton-aws: failed to build identity provider %q: %w", p.id, err)
		}
		rv = append(rv, r)
	}
	return rv, nil, nil
}

func (o *identityProviderResourceType) Entitlements(_ context.Context, _ *v2.Resource, _ resourceSdk.SyncOpAttrs) ([]*v2.Entitlement, *resourceSdk.SyncOpResults, error) {
	return nil, nil, nil
}

func (o *identityProviderResourceType) Grants(_ context.Context, _ *v2.Resource, _ resourceSdk.SyncOpAttrs) ([]*v2.Grant, *resourceSdk.SyncOpResults, error) {
	return nil, nil, nil
}
