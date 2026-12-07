package connector

import (
	"context"
	"sort"
	"sync"
	"testing"

	awsSdk "github.com/aws/aws-sdk-go-v2/aws"
	awsmiddleware "github.com/aws/aws-sdk-go-v2/aws/middleware"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamTypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/aws/smithy-go"
	smithymiddleware "github.com/aws/smithy-go/middleware"
	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	resourceSdk "github.com/conductorone/baton-sdk/pkg/types/resource"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

// opStub is the response for one IAM operation: an error, or a result.
type opStub struct {
	result any
	err    error
}

// opCalls counts the IAM operations that a stub client receives.
type opCalls struct {
	mu    sync.Mutex
	count map[string]int
}

func (c *opCalls) get(op string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.count[op]
}

// iamClientByOperation builds a real IAM client whose calls are answered by a
// Finalize middleware, chosen by operation name. No call reaches the network.
// It also counts each operation, so a test can prove that a call is not made.
func iamClientByOperation(stubs map[string]opStub) (*iam.Client, *opCalls) {
	calls := &opCalls{count: map[string]int{}}
	client := iam.New(iam.Options{
		Region:  "us-east-1",
		Retryer: awsSdk.NopRetryer{},
		APIOptions: []func(*smithymiddleware.Stack) error{
			func(stack *smithymiddleware.Stack) error {
				return stack.Finalize.Add(
					smithymiddleware.FinalizeMiddlewareFunc("stubByOperation",
						func(ctx context.Context, _ smithymiddleware.FinalizeInput, _ smithymiddleware.FinalizeHandler) (smithymiddleware.FinalizeOutput, smithymiddleware.Metadata, error) {
							op := awsmiddleware.GetOperationName(ctx)
							calls.mu.Lock()
							calls.count[op]++
							calls.mu.Unlock()
							stub, ok := stubs[op]
							if !ok {
								return smithymiddleware.FinalizeOutput{}, smithymiddleware.Metadata{}, &smithy.GenericAPIError{Code: "UnstubbedOperation", Message: op}
							}
							if stub.err != nil {
								return smithymiddleware.FinalizeOutput{}, smithymiddleware.Metadata{}, stub.err
							}
							return smithymiddleware.FinalizeOutput{Result: stub.result}, smithymiddleware.Metadata{}, nil
						}),
					smithymiddleware.Before,
				)
			},
		},
	})
	return client, calls
}

// getRoleDenied is the production error for a customer policy without iam:GetRole.
var getRoleDenied = &smithy.GenericAPIError{
	Code: "AccessDenied",
	Message: "User: arn:aws:sts::" + testRoleAcct + ":assumed-role/ConductorOneIntegration/BatonCrossAccountSession " +
		"is not authorized to perform: iam:GetRole on resource: role target because no identity-based policy allows the iam:GetRole action",
}

const testAttachedPolicyArn = "arn:aws:iam::aws:policy/ReadOnlyAccess"

// listRolesOutput returns one role, named target, with the trust document given.
func listRolesOutput(trustDocument *string) *iam.ListRolesOutput {
	return &iam.ListRolesOutput{Roles: []iamTypes.Role{{
		RoleName:                 awsSdk.String("target"),
		Arn:                      awsSdk.String("arn:aws:iam::" + testRoleAcct + ":role/target"),
		Path:                     awsSdk.String("/"),
		AssumeRolePolicyDocument: trustDocument,
	}}}
}

func listAttachedRolePoliciesOutput() *iam.ListAttachedRolePoliciesOutput {
	return &iam.ListAttachedRolePoliciesOutput{AttachedPolicies: []iamTypes.AttachedPolicy{{
		PolicyArn:  awsSdk.String(testAttachedPolicyArn),
		PolicyName: awsSdk.String("ReadOnlyAccess"),
	}}}
}

// listOneRole runs role List against the stub client and returns the one role.
func listOneRole(t *testing.T, o *roleResourceType) *v2.Resource {
	t.Helper()
	resources, _, err := o.List(context.Background(), nil, resourceSdk.SyncOpAttrs{})
	require.NoError(t, err)
	require.Len(t, resources, 1)
	return resources[0]
}

func grantKeys(grants []*v2.Grant) []string {
	var out []string
	for _, g := range grants {
		out = append(out, g.GetEntitlement().GetResource().GetId().GetResourceType()+"|"+
			g.GetPrincipal().GetId().GetResourceType()+"="+g.GetPrincipal().GetId().GetResource())
	}
	sort.Strings(out)
	return out
}

// This is the production failure: the customer policy does not allow iam:GetRole.
// Grants must not call GetRole. It reads the trust policy that List stored in the
// role profile, and it still returns the attached-policy grants.
func TestRoleGrants_TrustPolicyFromProfile_NoGetRoleCall(t *testing.T) {
	peer := "arn:aws:iam::" + testRoleAcct + ":role/peer"
	peerUser := "arn:aws:iam::" + testPeerAcct + ":user/bob"
	doc := trustDoc(t, allowStmt("sts:AssumeRole", awsPrincipal(peer, peerUser)))
	role := "arn:aws:iam::" + testRoleAcct + ":role/target"

	client, calls := iamClientByOperation(map[string]opStub{
		"ListRoles":                {result: listRolesOutput(awsSdk.String(doc))},
		"ListAttachedRolePolicies": {result: listAttachedRolePoliciesOutput()},
		"GetRole":                  {err: getRoleDenied},
	})
	o := iamRoleBuilder(client, nil, true, false)

	resource := listOneRole(t, o)
	grants, next, err := o.Grants(context.Background(), resource, resourceSdk.SyncOpAttrs{})
	require.NoError(t, err)
	require.Nil(t, next)
	require.Equal(t, []string{
		"iam_policy|role=" + role,
		"role|iam_user=" + peerUser,
		"role|role=" + peer,
	}, grantKeys(grants))
	require.Zero(t, calls.get("GetRole"), "Grants must not call iam:GetRole")
}

// A role with no trust policy in its profile has no trust grants, and that is not
// an error. Every IAM role has a trust policy, so the connector logs a sampled Warn.
func TestRoleGrants_NoTrustPolicyInProfile_NoTrustGrants(t *testing.T) {
	client, calls := iamClientByOperation(map[string]opStub{
		"ListRoles": {result: listRolesOutput(nil)},
	})
	o := iamRoleBuilder(client, nil, false, false)
	core, logs := newLogRecorder()

	grants, _, err := o.Grants(ctxWithLogger(zap.New(core)), listOneRole(t, o), resourceSdk.SyncOpAttrs{})
	require.NoError(t, err)
	require.Empty(t, grants)
	require.Zero(t, calls.get("GetRole"))

	var warns []recordedEntry
	for _, e := range logs.All() {
		if e.Level == zapcore.WarnLevel {
			warns = append(warns, e)
		}
	}
	require.Len(t, warns, 1)
	require.Contains(t, warns[0].Message, "no trust policy in its profile")
	require.EqualValues(t, 1, warns[0].ContextMap()["total_occurrences"])
}

// The missing trust policy warning is sampled: occurrences 1 and 10 of 20 are logged.
func TestRoleGrants_NoTrustPolicyInProfile_WarningIsSampled(t *testing.T) {
	client, _ := iamClientByOperation(map[string]opStub{
		"ListRoles": {result: listRolesOutput(nil)},
	})
	o := iamRoleBuilder(client, nil, false, false)
	resource := listOneRole(t, o)
	core, logs := newLogRecorder()
	ctx := ctxWithLogger(zap.New(core))

	for range 20 {
		_, _, err := o.Grants(ctx, resource, resourceSdk.SyncOpAttrs{})
		require.NoError(t, err)
	}

	var occurrences []any
	for _, e := range logs.All() {
		if e.Level == zapcore.WarnLevel {
			occurrences = append(occurrences, e.ContextMap()["total_occurrences"])
		}
	}
	require.Equal(t, []any{int64(1), int64(10)}, occurrences)
}

// A trust policy that cannot be parsed fails the sync, so C1 keeps the previous
// trust grants of the role and does not revoke them.
func TestRoleGrants_TrustPolicyErrors_AreReturned(t *testing.T) {
	cases := map[string]string{
		"invalid JSON":      "%7Bnot-json",
		"cannot URL-decode": "%zz",
	}
	for name, document := range cases {
		t.Run(name, func(t *testing.T) {
			client, calls := iamClientByOperation(map[string]opStub{
				"ListRoles": {result: listRolesOutput(awsSdk.String(document))},
			})
			o := iamRoleBuilder(client, nil, false, false)

			grants, _, err := o.Grants(context.Background(), listOneRole(t, o), resourceSdk.SyncOpAttrs{})
			require.Error(t, err)
			require.Contains(t, err.Error(), "arn:aws:iam::"+testRoleAcct+":role/target")
			require.Nil(t, grants)
			require.Zero(t, calls.get("GetRole"))
		})
	}
}
