package connector

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"strings"

	awsSdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/arn"
	aws_middleware "github.com/aws/aws-sdk-go-v2/aws/middleware"
	awsIdentityStoreTypes "github.com/aws/aws-sdk-go-v2/service/identitystore/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	smithy "github.com/aws/smithy-go"
	"github.com/aws/smithy-go/middleware"
	smithyhttp "github.com/aws/smithy-go/transport/http"
	"github.com/conductorone/baton-aws/internal/awspolicy"
	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	"github.com/conductorone/baton-sdk/pkg/annotations"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

const (
	// errCodeAccessDenied is the unmodeled code IAM (and STS) return for an authorization
	// failure; errCodeAccessDeniedException is the code carried by service-modeled
	// AccessDeniedException types, e.g. SSO Admin's.
	errCodeAccessDenied          = "AccessDenied"
	errCodeAccessDeniedException = "AccessDeniedException"
)

const (
	MembershipEntitlementIDTemplate   = "%s:%s:member"
	V1MembershipEntitlementIDTemplate = "membership:%s"
	// The format of grant IDs follows: 'grant:principal-type:principal-id:entitlement'.
	GrantIDTemplate   = "grant:%s:%s:%s"
	V1GrantIDTemplate = "grant:%s:%s"
)

func v1AnnotationsForResourceType(resourceTypeID string) annotations.Annotations {
	annos := annotations.Annotations{}
	annos.Update(&v2.V1Identifier{
		Id: resourceTypeID,
	})
	return annos
}

func fmtResourceId(rTypeID string, id string) *v2.ResourceId {
	return &v2.ResourceId{
		ResourceType: rTypeID,
		Resource:     id,
	}
}

func MembershipEntitlementID(resource *v2.ResourceId) string {
	return fmt.Sprintf(MembershipEntitlementIDTemplate, resource.ResourceType, resource.Resource)
}

func V1MembershipEntitlementID(resource *v2.ResourceId) string {
	return fmt.Sprintf(V1MembershipEntitlementIDTemplate, resource.Resource)
}

func GrantID(entitlement *v2.Entitlement, principalId *v2.ResourceId) string {
	return fmt.Sprintf(GrantIDTemplate, principalId.ResourceType, principalId.Resource, entitlement.Id)
}

func V1GrantID(entitlementID string, userID string) string {
	return fmt.Sprintf(V1GrantIDTemplate, entitlementID, userID)
}

// Convert accepts a list of T and returns a list of R based on the input func.
func Convert[T any, R any](slice []T, f func(in T) R) []R {
	ret := make([]R, 0, len(slice))
	for _, t := range slice {
		ret = append(ret, f(t))
	}
	return ret
}

func ssoGroupIdFromARN(input string) (string, error) {
	id, err := arn.Parse(input)
	if err != nil {
		return "", fmt.Errorf("ssoGroupIdFromARN: ARN Parse failed: %w", err)
	}
	_, after, found := strings.Cut(id.Resource, "/group/")
	if !found {
		return "", fmt.Errorf("ssoGroupIdFromARN: invalid resource '%s' in ARN", input)
	}
	if after == "" {
		return "", fmt.Errorf("ssoGroupIdFromARN: invalid resource '%s' in ARN", input)
	}
	return after, nil
}

func iamGroupNameFromARN(input string) (string, error) {
	id, err := arn.Parse(input)
	if err != nil {
		return "", fmt.Errorf("iamGroupIdFromARN: ARN Parse failed: %w", err)
	}
	val := path.Base(id.Resource)
	if val == "/" || val == "." {
		return "", fmt.Errorf("iamGroupIdFromARN: invalid resource '%s' in ARN", input)
	}

	return val, nil
}

func ssoUserIdFromARN(input string) (string, error) {
	id, err := arn.Parse(input)
	if err != nil {
		return "", fmt.Errorf("ssoUserIdFromARN: ARN Parse failed: %w", err)
	}
	_, after, found := strings.Cut(id.Resource, "/user/")
	if !found {
		return "", fmt.Errorf("ssoUserIdFromARN: invalid resource '%s' in ARN", input)
	}
	if after == "" {
		return "", fmt.Errorf("ssoUserIdFromARN: invalid resource '%s' in ARN", input)
	}
	return after, nil
}

func iamUserNameFromARN(input string) (string, error) {
	id, err := arn.Parse(input)
	if err != nil {
		return "", fmt.Errorf("iamUserNameFromARN: ARN Parse failed: %w", err)
	}
	val := path.Base(id.Resource)
	if val == "/" || val == "." {
		return "", fmt.Errorf("iamUserNameFromARN: invalid resource '%s' in ARN", input)
	}
	return val, nil
}

func iamRoleNameFromARN(input string) (string, error) {
	return ResourceWithoutPath("role", input)
}

func extractRequestID(md *middleware.Metadata) proto.Message {
	if md == nil {
		return nil
	}

	if !md.Has("RequestId") {
		return nil
	}

	reqId, hasReqId := aws_middleware.GetRequestIDMetadata(*md)
	if hasReqId {
		return &v2.RequestId{
			RequestId: reqId,
		}
	}

	return nil
}

// trustPrincipals holds the principals that a role's trust policy allows to
// assume it, split by principal kind.
//
// The aws, service and federated fields use the broad rule (hasAssumeRoleAction):
// a statement counts when it has any of the three assume-role actions. The NHI
// classifier uses them.
//
// The other fields pair the principal kind with the action that kind needs, so
// a grant is never made for a principal that cannot use it. The grant path uses
// assumeRoleAWS, assumeRoleService, samlFederated and webIdentityFederated.
type trustPrincipals struct {
	aws       []string
	service   []string
	federated []string

	// assumeRoleAWS and assumeRoleService come from statements with an action
	// that matches sts:AssumeRole.
	assumeRoleAWS     []string
	assumeRoleService []string
	// samlFederated comes from statements with an action that matches
	// sts:AssumeRoleWithSAML. webIdentityFederated comes from statements with an
	// action that matches sts:AssumeRoleWithWebIdentity.
	samlFederated        []string
	webIdentityFederated []string
}

// extractTrustPrincipalsByKind parses an IAM trust policy, either raw (URL-encoded,
// as IAM returns it) or decoded JSON (as the role profile stores it), and
// returns the principals of Allow statements by kind and by action pairing (see
// trustPrincipals). It is the single trust policy parser; the grant path and
// the NHI classifier both use it.
func extractTrustPrincipalsByKind(policyDocument string) (trustPrincipals, error) {
	var tp trustPrincipals

	decodedPolicy, err := awspolicy.DecodePolicyDocument(policyDocument)
	if err != nil {
		return tp, fmt.Errorf("baton-aws: failed to decode trust policy: %w", err)
	}

	var policy TrustPolicy
	if err := json.Unmarshal([]byte(decodedPolicy), &policy); err != nil {
		return tp, fmt.Errorf("baton-aws: failed to parse trust policy JSON: %w", err)
	}

	for _, statement := range policy.Statement {
		if statement.Effect != "Allow" {
			continue
		}
		if hasAssumeRoleAction(statement.Action) {
			tp.aws = append(tp.aws, statement.Principal.AWS...)
			tp.service = append(tp.service, statement.Principal.Service...)
			tp.federated = append(tp.federated, statement.Principal.Federated...)
		}
		if actionMatches(statement.Action, stsAssumeRole) {
			tp.assumeRoleAWS = append(tp.assumeRoleAWS, statement.Principal.AWS...)
			tp.assumeRoleService = append(tp.assumeRoleService, statement.Principal.Service...)
		}
		if actionMatches(statement.Action, stsAssumeRoleWithSAML) {
			tp.samlFederated = append(tp.samlFederated, statement.Principal.Federated...)
		}
		if actionMatches(statement.Action, stsAssumeRoleWithWebIdentity) {
			tp.webIdentityFederated = append(tp.webIdentityFederated, statement.Principal.Federated...)
		}
	}

	return tp, nil
}

// The STS actions that let a principal assume a role. They are in lower case
// because IAM action matching ignores case.
const (
	stsAssumeRole                = "sts:assumerole"
	stsAssumeRoleWithSAML        = "sts:assumerolewithsaml"
	stsAssumeRoleWithWebIdentity = "sts:assumerolewithwebidentity"
)

var stsAssumeActions = []string{
	stsAssumeRole,
	stsAssumeRoleWithSAML,
	stsAssumeRoleWithWebIdentity,
}

// hasAssumeRoleAction reports whether any action in the list allows one of the
// sts:AssumeRole* APIs. It is the broad rule that the NHI classifier uses. The
// grant path pairs the action with the principal kind (see trustPrincipals).
func hasAssumeRoleAction(actions Action) bool {
	for _, api := range stsAssumeActions {
		if actionMatches(actions, api) {
			return true
		}
	}
	return false
}

// actionMatches reports whether any action in the list allows the STS API api,
// which must be in lower case. An action matches when, ignoring case, it is an
// IAM glob pattern ("*" and "?") that matches api. So "*", "sts:*",
// "sts:AssumeRole*" and "STS:ASSUMEROLE" all match sts:assumerole.
func actionMatches(actions Action, api string) bool {
	for _, a := range actions {
		if iamGlobMatch(strings.ToLower(strings.TrimSpace(a)), api) {
			return true
		}
	}
	return false
}

// iamGlobMatch reports whether pattern matches s. "*" matches any run of
// characters (also none) and "?" matches exactly one character. Both inputs
// must already be lower case.
func iamGlobMatch(pattern, s string) bool {
	p, i := 0, 0
	star, mark := -1, 0
	for i < len(s) {
		switch {
		case p < len(pattern) && (pattern[p] == '?' || pattern[p] == s[i]):
			p++
			i++
		case p < len(pattern) && pattern[p] == '*':
			star = p
			mark = i
			p++
		case star >= 0:
			p = star + 1
			mark++
			i = mark
		default:
			return false
		}
	}
	for p < len(pattern) && pattern[p] == '*' {
		p++
	}
	return p == len(pattern)
}

// detectPrincipalResource analyzes a principal ARN and determines:
// which Baton resource type it corresponds to (IAM user or IAM role).
func detectPrincipalResource(principalARN string) (*v2.ResourceType, string, bool) {
	parsedARN, err := arn.Parse(principalARN)
	if err != nil {
		return nil, "", false
	}

	switch {
	// IAM User ARN (arn:aws:iam::123456789012:user/Alice)
	case strings.HasPrefix(parsedARN.Resource, "user/"):
		return resourceTypeIAMUser, principalARN, true
	// IAM Role ARN (arn:aws:iam::123456789012:role/DevRole)
	case strings.HasPrefix(parsedARN.Resource, "role/"):
		return resourceTypeRole, principalARN, true
	default:
		return nil, "", false
	}
}

// TrustPolicy represents an IAM trust policy document.
type TrustPolicy struct {
	Version   string      `json:"Version"`
	Statement []Statement `json:"Statement"`
}

// UnmarshalJSON handles Statement as either a single object or an array.
func (trustPolicy *TrustPolicy) UnmarshalJSON(data []byte) error {
	// Use type alias to avoid infinite recursion when calling json.Unmarshal
	type Alias TrustPolicy
	aux := &struct {
		Statement json.RawMessage `json:"Statement"`
		*Alias
	}{
		Alias: (*Alias)(trustPolicy),
	}

	err := json.Unmarshal(data, &aux)
	if err != nil {
		return fmt.Errorf("failed to parse trust policy JSON: %w", err)
	}

	// Try as array first
	var statementArray []Statement
	err = json.Unmarshal(aux.Statement, &statementArray)
	if err != nil {
		// Failed as array, try as single object
		var singleStatement Statement
		err = json.Unmarshal(aux.Statement, &singleStatement)
		if err != nil {
			return fmt.Errorf("statement must be object or array, got: %s", string(aux.Statement))
		}
		trustPolicy.Statement = []Statement{singleStatement}
		return nil
	}

	trustPolicy.Statement = statementArray
	return nil
}

// Statement represents a statement in an IAM policy.
type Statement struct {
	Effect    string    `json:"Effect"`
	Action    Action    `json:"Action"`
	Principal Principal `json:"Principal"`
}

// Action handles both string and array forms.
type Action []string

func (action *Action) UnmarshalJSON(data []byte) error {
	// Try string first
	var singleAction string
	err := json.Unmarshal(data, &singleAction)
	if err != nil {
		// Failed as string, try as array
		var actionArray []string
		err = json.Unmarshal(data, &actionArray)
		if err != nil {
			return fmt.Errorf("action must be string or array, got: %s", string(data))
		}
		*action = actionArray
		return nil
	}

	*action = []string{singleAction}
	return nil
}

// Principal represents the Principal field in an IAM statement. AWS principals
// drive assume-role grants; Service and Federated principals are kept only to
// classify the role's NHI type at sync time (see classifyRoleNHI).
type Principal struct {
	AWS       []string
	Service   []string
	Federated []string
}

func (principal *Principal) UnmarshalJSON(data []byte) error {
	// Try as object first (e.g., {"AWS": "...", "Service": "..."})
	var principalObj map[string]json.RawMessage
	err := json.Unmarshal(data, &principalObj)
	if err != nil {
		// Not an object, try as string (wildcard "*" or service principal)
		var principalStr string
		err = json.Unmarshal(data, &principalStr)
		if err != nil {
			// Not an object, not a string = invalid JSON
			return fmt.Errorf("principal must be object or string, got: %s", string(data))
		}
		// Valid string principal (wildcard or service), we ignore these
		return nil
	}

	for field, dest := range map[string]*[]string{
		awsDisplayName: &principal.AWS,
		"Service":      &principal.Service,
		"Federated":    &principal.Federated,
	} {
		raw, ok := principalObj[field]
		if !ok {
			continue
		}
		values, err := unmarshalStringOrArray(raw)
		if err != nil {
			return fmt.Errorf("%s field must be string or array, got: %s", field, string(raw))
		}
		*dest = values
	}

	return nil
}

// unmarshalStringOrArray parses a JSON value that may be either a single string
// or an array of strings.
func unmarshalStringOrArray(data json.RawMessage) ([]string, error) {
	var single string
	if err := json.Unmarshal(data, &single); err == nil {
		return []string{single}, nil
	}
	var array []string
	if err := json.Unmarshal(data, &array); err != nil {
		return nil, err
	}
	return array, nil
}

// awsThrottleErrorCodes contains AWS API error codes that indicate rate limiting.
// These codes mirror the retry list in the AWS SDK (aws/retry/standard.go).
var awsThrottleErrorCodes = map[string]struct{}{
	"Throttling":                             {},
	"ThrottlingException":                    {},
	"ThrottledException":                     {},
	"RequestThrottledException":              {},
	"TooManyRequestsException":               {},
	"ProvisionedThroughputExceededException": {},
	"RequestLimitExceeded":                   {},
	"BandwidthLimitExceeded":                 {},
	"LimitExceededException":                 {},
	"RequestThrottled":                       {},
	"SlowDown":                               {},
	"EC2ThrottledException":                  {},
}

var awsAuthErrorCodes = map[string]struct{}{
	"ExpiredToken":              {},
	"InvalidClientTokenId":      {},
	"InvalidSignatureException": {},
	"SignatureDoesNotMatch":     {},
}

// awsNotFoundErrorCodes contains AWS API error codes that mean the addressed
// resource no longer exists. Mapping these to gRPC codes.NotFound lets baton-sdk
// skip the current sync action (e.g. listing grants for a group deleted mid-sync)
// instead of failing the whole sync.
var awsNotFoundErrorCodes = map[string]struct{}{
	"ResourceNotFoundException": {},
	"NoSuchEntity":              {},
}

// hasAWSErrorCode reports whether err carries one of the given AWS API error
// codes.
//
// Matching on the code rather than on a modeled error type is what makes this
// reliable: IAM answers over the HTTP Query protocol and the SDK only produces
// the typed exception when it recognizes the shape, so the same condition can
// arrive as a *smithy.GenericAPIError carrying the identical code. Every modeled
// type reports its own code through the same interface, so the code covers both.
//
// It reads only the code, never the message, so it is safe on a response-less
// *smithyhttp.ResponseError whose Error() panics.
func hasAWSErrorCode(err error, errorCodes map[string]struct{}) bool {
	code := awsErrorCode(err)
	if code == "" {
		return false
	}
	_, ok := errorCodes[code]
	return ok
}

// maxMalformedResponseErrorDepth bounds how far wrapAWSError follows a malformed
// *smithyhttp.ResponseError down its own chain. The SDK does not nest these;
// eight is a margin so a self-wrapping error cannot spin forever.
const maxMalformedResponseErrorDepth = 8

// wrapAWSError converts AWS API errors into gRPC status codes so the baton-sdk
// sync engine can retry, skip, or fail appropriately. Unclassified errors are
// returned unchanged.
//
// Note: status.Error intentionally converts the error to a message string,
// breaking the errors.As/errors.Is chain. This is acceptable because the SDK
// only inspects the gRPC status code to decide whether to retry or skip; it does
// not unwrap the underlying AWS error.
func wrapAWSError(err error) error {
	return wrapAWSErrorAtDepth(err, 0)
}

func wrapAWSErrorAtDepth(err error, depth int) error {
	if err == nil {
		return nil
	}

	// A response-less *smithyhttp.ResponseError panics inside its own Error(), and
	// everything below reads the message: status.FromError formats err.Error() on
	// its fallthrough. So the malformed shape is resolved first, from the error it
	// wraps, without the chain's text ever being read.
	if responseErr, ok := malformedResponseError(err); ok {
		if responseErr.Err == nil || depth >= maxMalformedResponseErrorDepth {
			return status.Error(codes.Unknown, "baton-aws: AWS returned a malformed error carrying no HTTP response")
		}
		return wrapAWSErrorAtDepth(responseErr.Err, depth+1)
	}

	// If it's already a gRPC error, return it unchanged.
	if _, ok := status.FromError(err); ok {
		return err
	}

	var apiErr smithy.APIError
	if errors.As(err, &apiErr) {
		if _, isThrottle := awsThrottleErrorCodes[apiErr.ErrorCode()]; isThrottle {
			return status.Error(codes.Unavailable, err.Error())
		}
		if _, isAuthError := awsAuthErrorCodes[apiErr.ErrorCode()]; isAuthError {
			return status.Error(codes.Unauthenticated, err.Error())
		}
		if _, isNotFound := awsNotFoundErrorCodes[apiErr.ErrorCode()]; isNotFound {
			return status.Error(codes.NotFound, err.Error())
		}
	}

	if isAccessDeniedError(err) {
		return status.Error(codes.PermissionDenied, err.Error())
	}

	var responseErr *smithyhttp.ResponseError
	if errors.As(err, &responseErr) &&
		responseErr.HTTPStatusCode() >= 500 {
		return status.Error(codes.Unavailable, err.Error())
	}

	return err
}

// malformedResponseError reports whether the outermost *smithyhttp.ResponseError
// in the chain carries no HTTP response.
//
// Only the outermost one is checked, because that is the node whose Error()
// this function must never call: ResponseError.Error() formats StatusCode with
// no recover, so a missing response panics. fmt recovers that panic only when
// Error() is invoked as a format argument, not when status.FromError calls it
// directly. A well-formed outer ResponseError keeps its own classification,
// including the >= 500 mapping.
func malformedResponseError(err error) (*smithyhttp.ResponseError, bool) {
	var responseErr *smithyhttp.ResponseError
	if !errors.As(err, &responseErr) {
		return nil, false
	}
	if responseErr.Response != nil && responseErr.Response.Response != nil {
		return nil, false
	}
	return responseErr, true
}

// isNotFoundError reports whether err is an AWS (or already-classified gRPC)
// not-found. Use this after wrapAWSError, which breaks errors.As on the AWS type.
func isNotFoundError(err error) bool {
	if err == nil {
		return false
	}
	if status.Code(err) == codes.NotFound {
		return true
	}
	return hasAWSErrorCode(err, awsNotFoundErrorCodes)
}

// isCredentialsRetrievalError reports whether err originated in an STS credential
// retrieval rather than in the API call the caller actually made.
//
// Cross-account clients hold auto-refreshing assumed-role credentials, so when a
// re-assume fails mid-sync (role deleted, trust policy edited, SCP change) STS returns
// AccessDenied and the SDK surfaces it at the call site — the whole chain is %w-wrapped
// and reachable by errors.As:
//
//	iam.<Op> err → smithy.OperationError{ServiceID:"IAM"} → "get identity: %w"
//	  → "get credentials: %w" → CredentialsCache → AssumeRoleProvider
//	  → smithy.OperationError{ServiceID:"STS"} → GenericAPIError{Code:"AccessDenied"}
//
// Without this check isAccessDeniedError matches that error and the fail-soft skips
// treat a credentials outage as "this resource denied us", producing a sync that reports
// success with grants silently missing. Absent grants read as revoked access downstream,
// so a partial sync is worse than a hard failure: credential problems must be loud.
//
// A plain errors.As is not enough: it matches the OUTERMOST *smithy.OperationError, which
// is the caller's own service (IAM), and would never see the STS one nested beneath it.
// So each match that is not STS is stepped past, and the search resumes underneath it.
func isCredentialsRetrievalError(err error) bool {
	return stsOperationError(err) != nil
}

// stsOperationError returns the outermost STS *smithy.OperationError in err's chain, or
// nil. A plain errors.As would stop at the outermost OperationError of any service, so each
// non-STS match is stepped past and the search resumes underneath it.
func stsOperationError(err error) *smithy.OperationError {
	for e := err; e != nil; {
		var opErr *smithy.OperationError
		if !errors.As(e, &opErr) {
			return nil
		}
		if opErr.ServiceID == sts.ServiceID {
			return opErr
		}
		e = errors.Unwrap(opErr)
	}
	return nil
}

// errCodeRegionDisabled is what STS returns when its endpoint is not activated for the
// target account in the region the connector calls from.
const errCodeRegionDisabled = "RegionDisabledException"

// isSkippableAssumeRoleError reports whether an AssumeRole failure into a member account
// is a definitive, per-account refusal, after which skipping that account's IAM surface
// is the correct outcome:
//
//   - AccessDenied: the role is absent, does not trust the caller, or the caller's own
//     policy does not allow assuming it. STS does not distinguish these, so a mistyped
//     role name also lands here; logSkippedAccounts adds a hint naming the role when
//     a page refuses accounts while no account in the sync has accepted the role yet.
//   - RegionDisabledException: STS is not activated for that account in this region.
//
// Anything else — throttling (after the SDK's own retries), 5xx, network errors, context
// cancellation, invalid calling credentials — says nothing about the account and must
// fail the sync rather than drop the account.
//
// The refusal must come from the member-account AssumeRole itself. When the connector's
// own credentials are an assumed role, signing that call can first refresh them through a
// nested STS AssumeRole; if the refresh is denied, the chain carries a second, inner
// OperationError whose AccessDenied is about the connector's identity, not the account.
// That is a failure of every probe, so it is returned rather than skipped.
func isSkippableAssumeRoleError(err error) bool {
	opErr := stsOperationError(err)
	if opErr == nil {
		return false
	}
	var nested *smithy.OperationError
	if errors.As(opErr.Err, &nested) {
		return false
	}
	switch awsErrorCode(opErr.Err) {
	case errCodeAccessDenied, errCodeRegionDisabled:
		return true
	}
	return false
}

// awsErrorCode returns the AWS error code carried by err, or "" if it carries none.
// It reads only the code, so it is safe on a response-less *smithyhttp.ResponseError.
func awsErrorCode(err error) string {
	var apiErr smithy.APIError
	if errors.As(err, &apiErr) {
		return apiErr.ErrorCode()
	}
	return ""
}

// isAccessDeniedError reports whether err is a resource-level authorization denial that
// the caller may safely skip.
//
// Both spellings are matched: IAM models no AccessDenied* error type and returns an
// unmodeled GenericAPIError with code "AccessDenied", while SSO Admin returns a typed
// *ssoadmin.AccessDeniedException whose ErrorCode() is "AccessDeniedException". Matching
// only the former left the fail-soft skips in permission_set.go and inline_policy.go dead
// for SSO Admin, failing the sync instead of degrading.
//
// Credential-retrieval failures are explicitly excluded — see isCredentialsRetrievalError.
func isAccessDeniedError(err error) bool {
	if isCredentialsRetrievalError(err) {
		return false
	}

	// Read the AWS error code before status.FromError: a response-less
	// *smithyhttp.ResponseError panics when its message is formatted, but the
	// APIError it wraps is still reachable through errors.As.
	var apiErr smithy.APIError
	if errors.As(err, &apiErr) {
		switch apiErr.ErrorCode() {
		case errCodeAccessDenied, errCodeAccessDeniedException:
			return true
		}
	}
	if _, malformed := malformedResponseError(err); malformed {
		return false
	}

	if code, ok := status.FromError(err); ok {
		return code.Code() == codes.PermissionDenied
	}
	return false
}

type ssoUserCreateProfile struct {
	UserName    string
	GivenName   string
	FamilyName  string
	DisplayName string
	Email       string
}

func getSsoUserEmail(user awsIdentityStoreTypes.User) string {
	email := ""
	username := awsSdk.ToString(user.UserName)
	if strings.Contains(username, "@") {
		email = username
	}
	return email
}

const (
	profileKeyAwsUserName    = "aws_user_name"
	profileKeyAwsDisplayName = "aws_display_name"
	profileKeyAwsUserID      = "aws_user_id"
	profileKeyAwsUserType    = "aws_user_type"
)

// ssoUserIdentityProfile is the single writer of the Identity Center user
// profile keys. aws_user_name holds the Identity Center USERNAME (the
// CloudTrail role-session name), NOT the display name. aws_display_name
// carries the display name and is ALWAYS present (possibly ""), so key
// presence is stable across users. Profile keys are never removed and
// value types are never changed: adding or removing profile keys or changing
// their value types mid-stream would break existing resource profiles.
func ssoUserIdentityProfile(userName, displayName, userID string, externalIDs []awsIdentityStoreTypes.ExternalId) map[string]interface{} {
	profile := make(map[string]interface{})
	profile[profileKeyAwsUserType] = ssoType
	profile[profileKeyAwsUserName] = userName
	profile[profileKeyAwsDisplayName] = displayName
	profile[profileKeyAwsUserID] = userID
	if len(externalIDs) >= 1 {
		lv := []interface{}{}
		for _, ext := range externalIDs {
			lv = append(lv, map[string]interface{}{
				"id":     awsSdk.ToString(ext.Id),
				"issuer": awsSdk.ToString(ext.Issuer),
			})
		}
		profile["external_ids"] = lv
	}
	return profile
}

func ssoUserProfile(_ context.Context, user awsIdentityStoreTypes.User) map[string]interface{} {
	return ssoUserIdentityProfile(
		awsSdk.ToString(user.UserName),
		awsSdk.ToString(user.DisplayName),
		awsSdk.ToString(user.UserId),
		user.ExternalIds,
	)
}

func getSsoUserCreateProfile(accountInfo *v2.AccountInfo) (*ssoUserCreateProfile, error) {
	if accountInfo == nil || accountInfo.Profile == nil {
		return nil, errors.New("missing account profile")
	}
	pMap := accountInfo.Profile.AsMap()

	userName, err := requireStringProfileField(pMap, profileKeyUserName)
	if err != nil {
		return nil, err
	}
	givenName, err := requireStringProfileField(pMap, profileKeyGivenName)
	if err != nil {
		return nil, err
	}
	familyName, err := requireStringProfileField(pMap, profileKeyFamilyName)
	if err != nil {
		return nil, err
	}
	email, err := requireStringProfileField(pMap, profileKeyEmail)
	if err != nil {
		return nil, err
	}

	displayName, _ := pMap[profileKeyDisplayName].(string)
	if displayName == "" {
		displayName = givenName + " " + familyName
	}

	return &ssoUserCreateProfile{
		UserName:    userName,
		GivenName:   givenName,
		FamilyName:  familyName,
		DisplayName: displayName,
		Email:       email,
	}, nil
}

func requireStringProfileField(pMap map[string]interface{}, key string) (string, error) {
	raw, ok := pMap[key]
	if !ok {
		return "", fmt.Errorf("missing %q", key)
	}
	s, ok := raw.(string)
	if !ok || s == "" {
		return "", fmt.Errorf("%q must be a non-empty string", key)
	}
	return s, nil
}

func invalidAccountProfileError(target string, err error) error {
	return status.Errorf(codes.InvalidArgument,
		"baton-aws: cannot create %s account: %v; check the account provisioning mappings",
		target, err)
}
