package connector

import (
	"context"
	"testing"

	awsSdk "github.com/aws/aws-sdk-go-v2/aws"
	awsmiddleware "github.com/aws/aws-sdk-go-v2/aws/middleware"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamTypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/aws/smithy-go"
	smithymiddleware "github.com/aws/smithy-go/middleware"
	resourceSdk "github.com/conductorone/baton-sdk/pkg/types/resource"
	"github.com/stretchr/testify/require"
)

// opStub is the response for one IAM operation: an error, or a result.
type opStub struct {
	result any
	err    error
}

// iamClientByOperation builds a real IAM client whose calls are answered by a
// Finalize middleware, chosen by operation name. No call reaches the network.
func iamClientByOperation(stubs map[string]opStub) *iam.Client {
	return iam.New(iam.Options{
		Region:  "us-east-1",
		Retryer: awsSdk.NopRetryer{},
		APIOptions: []func(*smithymiddleware.Stack) error{
			func(stack *smithymiddleware.Stack) error {
				return stack.Finalize.Add(
					smithymiddleware.FinalizeMiddlewareFunc("stubByOperation",
						func(ctx context.Context, _ smithymiddleware.FinalizeInput, _ smithymiddleware.FinalizeHandler) (smithymiddleware.FinalizeOutput, smithymiddleware.Metadata, error) {
							stub, ok := stubs[awsmiddleware.GetOperationName(ctx)]
							if !ok {
								return smithymiddleware.FinalizeOutput{}, smithymiddleware.Metadata{}, &smithy.GenericAPIError{Code: "UnstubbedOperation"}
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
}

func roleGrantsBuilder(client *iam.Client, syncPolicies bool) *roleResourceType {
	b := iamRoleBuilder(client, nil, syncPolicies, false)
	return b
}

func getRoleOutput(doc *string) *iam.GetRoleOutput {
	return &iam.GetRoleOutput{Role: &iamTypes.Role{
		RoleName:                 awsSdk.String("target"),
		Arn:                      awsSdk.String("arn:aws:iam::" + testRoleAcct + ":role/target"),
		AssumeRolePolicyDocument: doc,
	}}
}

func runRoleGrants(t *testing.T, o *roleResourceType) (int, error) {
	t.Helper()
	grants, _, err := o.Grants(context.Background(), testRole(t), resourceSdk.SyncOpAttrs{})
	return len(grants), err
}

func TestRoleGrants_GetRoleNoSuchEntity_SkipsWithoutError(t *testing.T) {
	o := roleGrantsBuilder(iamClientByOperation(map[string]opStub{
		"GetRole": {err: &iamTypes.NoSuchEntityException{}},
	}), false)
	n, err := runRoleGrants(t, o)
	require.NoError(t, err)
	require.Zero(t, n)
}

func TestRoleGrants_GetRoleErrors_AreReturned(t *testing.T) {
	cases := map[string]error{
		"access denied": &smithy.GenericAPIError{Code: "AccessDenied", Message: "denied"},
		"throttling":    &smithy.GenericAPIError{Code: "Throttling", Message: "slow down"},
	}
	for name, apiErr := range cases {
		t.Run(name, func(t *testing.T) {
			o := roleGrantsBuilder(iamClientByOperation(map[string]opStub{
				"GetRole": {err: apiErr},
			}), false)
			_, err := runRoleGrants(t, o)
			require.Error(t, err)
		})
	}
}

func TestRoleGrants_GetRoleEmptyRole_IsError(t *testing.T) {
	o := roleGrantsBuilder(iamClientByOperation(map[string]opStub{
		"GetRole": {result: &iam.GetRoleOutput{}},
	}), false)
	_, err := runRoleGrants(t, o)
	require.Error(t, err)
}

func TestRoleGrants_UnparseableTrustPolicy_IsError(t *testing.T) {
	o := roleGrantsBuilder(iamClientByOperation(map[string]opStub{
		"GetRole": {result: getRoleOutput(awsSdk.String("%7Bnot-json"))},
	}), false)
	_, err := runRoleGrants(t, o)
	require.Error(t, err)
	require.Contains(t, err.Error(), "arn:aws:iam::"+testRoleAcct+":role/target")
}

func TestRoleGrants_NormalRole_TrustAndPolicyGrants(t *testing.T) {
	doc := trustDoc(t, allowStmt("sts:AssumeRole", awsPrincipal("arn:aws:iam::"+testRoleAcct+":user/alice")))
	o := roleGrantsBuilder(iamClientByOperation(map[string]opStub{
		"GetRole": {result: getRoleOutput(awsSdk.String(doc))},
		"ListAttachedRolePolicies": {result: &iam.ListAttachedRolePoliciesOutput{
			AttachedPolicies: []iamTypes.AttachedPolicy{{
				PolicyName: awsSdk.String("p1"),
				PolicyArn:  awsSdk.String("arn:aws:iam::aws:policy/p1"),
			}},
		}},
	}), true)
	grants, _, err := o.Grants(context.Background(), testRole(t), resourceSdk.SyncOpAttrs{})
	require.NoError(t, err)
	require.Len(t, grants, 2, "one trust grant and one attached-policy grant")
}
