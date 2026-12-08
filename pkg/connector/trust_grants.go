package connector

import (
	"fmt"
	"strings"

	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	"github.com/conductorone/baton-sdk/pkg/annotations"
	"github.com/conductorone/baton-sdk/pkg/types/grant"
	resourceSdk "github.com/conductorone/baton-sdk/pkg/types/resource"
)

// roleAssignmentGrantableTo lists the principal types that can hold the role
// "assignment" entitlement. Add one entry for each new principal type.
var roleAssignmentGrantableTo = []*v2.ResourceType{
	resourceTypeIAMUser,
	resourceTypeRole,
	resourceTypeIAMGroup,
	resourceTypeSSOUser,
	resourceTypeServicePrincipal,
	resourceTypeIdentityProvider,
	resourceTypeAccountPrincipal,
}

// trustGrantScope says which opt-in principal types the connector was told to
// sync. It is built from the type filter that the connector receives. A grant to a
// type that is not synced would point at a missing resource, so the role does not
// emit it. This is a best effort. In hosted C1 with selective sync and no saved
// selection, C1 sends no type filter, so the scope has all types on and the role
// emits these grants. The SDK ingest filter then drops them and nothing is lost.
type trustGrantScope struct {
	servicePrincipals bool
	identityProviders bool
	accountPrincipals bool
}

// allTrustGrants is the scope in which every opt-in principal type syncs.
var allTrustGrants = trustGrantScope{servicePrincipals: true, identityProviders: true, accountPrincipals: true}

// principalRef names the resource that a trust principal maps to.
type principalRef struct {
	resourceType *v2.ResourceType
	id           string
}

// classifyTrustPrincipals maps the AWS principals that can use sts:AssumeRole to
// principal refs. Role and user ARNs in any account give a ref. When
// accountPrincipals is true, an account root ARN and a bare account ID give an
// account_principal ref, and the two forms of one account give one ref. A bare
// ID gets rolePartition. When it is false, they are counted as unsupported.
// baton-aws supports the aws and aws-cn partitions. A trust policy can name an
// account as arn:<partition>:iam::<acct>:root or as a bare <acct>. Both forms
// must give the same ID. The bare form has no partition, so it takes the
// partition of the role ARN. A role is always in the partition of the
// connector, so this value is the same for all roles of a sync. It stays a
// parameter, so the result depends only on the role ARN.
// Every other principal is counted by reason. A ref appears once.
func classifyTrustPrincipals(tp trustPrincipals, rolePartition string, accountPrincipals bool) ([]principalRef, skipCounts) {
	var (
		refs  []principalRef
		skips skipCounts
		seen  = map[string]bool{}
	)
	for _, p := range tp.assumeRoleAWS {
		p = strings.TrimSpace(p)
		switch {
		case p == "":
			continue
		case strings.Contains(p, "*"):
			skips.Wildcard++
			continue
		}
		if accountPrincipals {
			if ref, ok := accountPrincipalID(p, rolePartition); ok {
				key := resourceTypeAccountPrincipal.Id + "|" + ref.id
				if !seen[key] {
					seen[key] = true
					refs = append(refs, principalRef{resourceType: resourceTypeAccountPrincipal, id: ref.id})
				}
				continue
			}
		}
		resourceType, id, ok := detectPrincipalResource(p)
		if !ok {
			skips.Unsupported++
			continue
		}
		key := resourceType.Id + "|" + id
		if seen[key] {
			continue
		}
		seen[key] = true
		refs = append(refs, principalRef{resourceType: resourceType, id: id})
	}
	return refs, skips
}

// grantsForTrust builds the role "assignment" grants for the principals of a
// trust policy. It is a pure function, so tests need no AWS client. Role
// principals get GrantExpandable. A principal that has no valid resource ID is
// skipped and counted as unsupported, so it cannot drop the other grants.
func grantsForTrust(role *v2.Resource, tp trustPrincipals, scope trustGrantScope) ([]*v2.Grant, skipCounts) {
	return grantsForTrustWith(role, tp, scope, resourceSdk.NewResourceID)
}

// newPrincipalID builds the resource ID of a principal. It is a seam for tests.
type newPrincipalID func(*v2.ResourceType, any) (*v2.ResourceId, error)

func grantsForTrustWith(role *v2.Resource, tp trustPrincipals, scope trustGrantScope, newID newPrincipalID) ([]*v2.Grant, skipCounts) {
	refs, skips := classifyTrustPrincipals(tp, partitionOfARN(role.GetId().GetResource()), scope.accountPrincipals)
	if scope.servicePrincipals || scope.identityProviders {
		services, providers, extra := classifyServiceAndProviders(tp)
		skips.add(extra)
		if scope.servicePrincipals {
			for _, s := range services {
				refs = append(refs, principalRef{resourceType: resourceTypeServicePrincipal, id: s.id})
			}
		}
		if scope.identityProviders {
			for _, p := range providers {
				refs = append(refs, principalRef{resourceType: resourceTypeIdentityProvider, id: p.id})
			}
		}
	}
	grants := make([]*v2.Grant, 0, len(refs))
	for _, ref := range refs {
		principal, err := newID(ref.resourceType, ref.id)
		if err != nil {
			skips.Unsupported++
			continue
		}
		var grantAnnos annotations.Annotations
		if ref.resourceType == resourceTypeRole {
			grantAnnos.Update(&v2.GrantExpandable{
				EntitlementIds: []string{
					fmt.Sprintf("%s:%s:%s", resourceTypeRole.Id, ref.id, roleAssignmentEntitlement),
				},
			})
		}
		g := grant.NewGrant(role, roleAssignmentEntitlement, principal)
		if len(grantAnnos) > 0 {
			g.Annotations = grantAnnos
		}
		grants = append(grants, g)
	}
	return grants, skips
}
