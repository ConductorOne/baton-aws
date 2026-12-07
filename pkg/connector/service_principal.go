package connector

import (
	"context"
	"fmt"
	"strings"

	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	resourceSdk "github.com/conductorone/baton-sdk/pkg/types/resource"
)

// servicePrincipalResourceType lists the AWS services that role trust policies
// name. The grants to the roles live on the role resource type.
type servicePrincipalResourceType struct {
	resourceType *v2.ResourceType
	scan         *trustScanSource
}

func servicePrincipalBuilder(scan *trustScanSource) *servicePrincipalResourceType {
	return &servicePrincipalResourceType{resourceType: resourceTypeServicePrincipal, scan: scan}
}

func (o *servicePrincipalResourceType) ResourceType(_ context.Context) *v2.ResourceType {
	return o.resourceType
}

func (o *servicePrincipalResourceType) List(ctx context.Context, parentId *v2.ResourceId, opts resourceSdk.SyncOpAttrs) ([]*v2.Resource, *resourceSdk.SyncOpResults, error) {
	if parentId != nil {
		return nil, nil, nil
	}
	result, next, err := o.scan.page(ctx, opts.Session, opts.SyncID, o.resourceType.Id, opts.PageToken.Token)
	if err != nil {
		return nil, nil, err
	}
	rv, _, err := servicePrincipalResources(result.services)
	if err != nil {
		return nil, nil, err
	}
	if next == "" {
		return rv, nil, nil
	}
	return rv, &resourceSdk.SyncOpResults{NextPageToken: next}, nil
}

func servicePrincipalResources(services []serviceRef) ([]*v2.Resource, *resourceSdk.SyncOpResults, error) {
	rv := make([]*v2.Resource, 0, len(services))
	for _, s := range services {
		// aws_service_prefix is the first label of the service host name (for
		// example "lambda" from "lambda.amazonaws.com"). It is not always the
		// product name.
		servicePrefix, _, _ := strings.Cut(s.name, ".")
		profile := map[string]interface{}{
			"aws_service_principal": s.name,
			"aws_service_prefix":    servicePrefix,
		}
		r, err := resourceSdk.NewAppResource(
			s.name,
			resourceTypeServicePrincipal,
			s.id,
			nil,
			resourceSdk.WithResourceProfile(profile),
		)
		if err != nil {
			return nil, nil, fmt.Errorf("baton-aws: failed to build service principal %q: %w", s.name, err)
		}
		rv = append(rv, r)
	}
	return rv, nil, nil
}

func (o *servicePrincipalResourceType) Entitlements(_ context.Context, _ *v2.Resource, _ resourceSdk.SyncOpAttrs) ([]*v2.Entitlement, *resourceSdk.SyncOpResults, error) {
	return nil, nil, nil
}

func (o *servicePrincipalResourceType) Grants(_ context.Context, _ *v2.Resource, _ resourceSdk.SyncOpAttrs) ([]*v2.Grant, *resourceSdk.SyncOpResults, error) {
	return nil, nil, nil
}
