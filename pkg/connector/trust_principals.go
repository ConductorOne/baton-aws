package connector

import (
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws/arn"
)

// Provider kinds. They are the values of the aws_provider_kind profile field.
const (
	providerKindSAML = "saml"
	providerKindOIDC = "oidc"
)

const (
	servicePrincipalIDPrefix = "service:"
	bareProviderIDPrefix     = "federated:"
)

// serviceRef is a service principal that a trust policy names. id is the
// resource ID. name is the lower-case service name, the same text as the ID
// suffix.
type serviceRef struct {
	id   string
	name string
}

// providerRef is an identity provider that a trust policy names. id is the
// resource ID. name is lower case for a bare provider name and as written in the
// ARN for an ARN provider. arn is empty for a bare provider name. accountID is the account
// of the provider ARN, and it is empty for a bare name.
type providerRef struct {
	id        string
	kind      string
	arn       string
	name      string
	accountID string
}

// servicePrincipalID returns the resource ID of a service principal. The scan
// and the grants both use it, so a grant principal ID always equals the ID of
// the emitted resource. AWS service names are not case sensitive in practice,
// so the ID and the display name both use the lower-case name. They do not
// depend on the page order.
func servicePrincipalID(name string) (string, bool) {
	name = strings.TrimSpace(name)
	if name == "" || strings.Contains(name, "*") {
		return "", false
	}
	return servicePrincipalIDPrefix + strings.ToLower(name), true
}

// identityProviderID returns the resource ID and the kind of an identity
// provider that a trust policy names in a Federated principal. An ARN keeps
// its text as the ID. A bare name (for example cognito-identity.amazonaws.com)
// gets the "federated:" prefix and lower case, because it is a host name. The
// scan and the grants both use this function.
func identityProviderID(value string) (providerRef, bool) {
	value = strings.TrimSpace(value)
	if value == "" || strings.Contains(value, "*") {
		return providerRef{}, false
	}
	if !strings.HasPrefix(value, "arn:") {
		return providerRef{
			id:   bareProviderIDPrefix + strings.ToLower(value),
			kind: providerKindOIDC,
			name: strings.ToLower(value),
		}, true
	}
	parsed, err := arn.Parse(value)
	if err != nil || parsed.Service != "iam" {
		return providerRef{}, false
	}
	var kind, name string
	switch {
	case strings.HasPrefix(parsed.Resource, "saml-provider/"):
		kind, name = providerKindSAML, strings.TrimPrefix(parsed.Resource, "saml-provider/")
	case strings.HasPrefix(parsed.Resource, "oidc-provider/"):
		kind, name = providerKindOIDC, strings.TrimPrefix(parsed.Resource, "oidc-provider/")
	default:
		return providerRef{}, false
	}
	if name == "" {
		return providerRef{}, false
	}
	return providerRef{id: value, kind: kind, arn: value, name: name, accountID: parsed.AccountID}, true
}

// classifyServiceAndProviders maps the Service and Federated principals of a
// trust policy to refs. It uses the paired lists only: a Service principal
// counts with an sts:AssumeRole action, a SAML provider with
// sts:AssumeRoleWithSAML, and an OIDC provider (ARN or bare name) with
// sts:AssumeRoleWithWebIdentity. A value that does not fit is counted by reason.
// Each ID appears once.
func classifyServiceAndProviders(tp trustPrincipals) ([]serviceRef, []providerRef, skipCounts) {
	var (
		services  []serviceRef
		providers []providerRef
		skips     skipCounts
		seen      = map[string]bool{}
	)
	for _, s := range tp.assumeRoleService {
		if strings.TrimSpace(s) == "" {
			continue
		}
		if strings.Contains(s, "*") {
			skips.Wildcard++
			continue
		}
		// servicePrincipalID fails only for a blank or wildcard value, which the
		// checks above skip, so the ID is always valid here.
		id, _ := servicePrincipalID(s)
		if seen[id] {
			continue
		}
		seen[id] = true
		services = append(services, serviceRef{id: id, name: strings.ToLower(strings.TrimSpace(s))})
	}
	addProviders := func(values []string, want string) {
		for _, v := range values {
			if strings.TrimSpace(v) == "" {
				continue
			}
			if strings.Contains(v, "*") {
				skips.Wildcard++
				continue
			}
			ref, ok := identityProviderID(v)
			if !ok || ref.kind != want {
				skips.Unsupported++
				continue
			}
			if seen[ref.id] {
				continue
			}
			seen[ref.id] = true
			providers = append(providers, ref)
		}
	}
	addProviders(tp.samlFederated, providerKindSAML)
	addProviders(tp.webIdentityFederated, providerKindOIDC)
	return services, providers, skips
}

// accountPrincipalRef is an account root principal that a trust policy names.
// id is the resource ID, accountID is the 12-digit account, and partition is
// the partition of the ID.
type accountPrincipalRef struct {
	id        string
	accountID string
	partition string
}

// accountRootID builds the root ARN of an account.
func accountRootID(partition, accountID string) string {
	return "arn:" + partition + ":iam::" + accountID + ":root"
}

// isAccountID reports whether s is a 12-digit AWS account ID.
func isAccountID(s string) bool {
	if len(s) != 12 {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// partitionOfARN returns the partition of an ARN, or the commercial partition
// when the value is not an ARN.
func partitionOfARN(value string) string {
	parsed, err := arn.Parse(value)
	if err != nil || parsed.Partition == "" {
		return awsPartition
	}
	return parsed.Partition
}

// accountPrincipalID returns the account principal that a trust policy value
// names. It accepts arn:<partition>:iam::<12 digits>:root and a bare 12-digit
// account ID. The ID is the root ARN. A bare ID gets rolePartition, the
// partition of the role ARN. A trust policy can name an account in the root
// form or in the bare form, and both must give the same ID. The bare form has
// no partition. A role cannot be in another partition than the connector, so
// the role partition is the correct one. Any other value is not an account principal. The
// scan and the grants both use this function, so a grant principal ID always
// equals the ID of the emitted resource.
func accountPrincipalID(value, rolePartition string) (accountPrincipalRef, bool) {
	value = strings.TrimSpace(value)
	if isAccountID(value) {
		if rolePartition == "" {
			rolePartition = awsPartition
		}
		return accountPrincipalRef{id: accountRootID(rolePartition, value), accountID: value, partition: rolePartition}, true
	}
	if !strings.HasPrefix(value, "arn:") {
		return accountPrincipalRef{}, false
	}
	parsed, err := arn.Parse(value)
	if err != nil || parsed.Service != "iam" || parsed.Region != "" ||
		parsed.Resource != "root" || parsed.Partition == "" || !isAccountID(parsed.AccountID) {
		return accountPrincipalRef{}, false
	}
	return accountPrincipalRef{id: accountRootID(parsed.Partition, parsed.AccountID), accountID: parsed.AccountID, partition: parsed.Partition}, true
}
