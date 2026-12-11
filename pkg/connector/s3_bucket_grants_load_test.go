package connector

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"testing"
	"time"

	awsSdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamTypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	"github.com/conductorone/baton-sdk/pkg/pagination"
	resourceSdk "github.com/conductorone/baton-sdk/pkg/types/resource"
	"github.com/stretchr/testify/require"
)

// TestS3BucketGrantsLoad is a synthetic scale check, skipped unless
// BATON_AWS_LOAD_TEST=1. It builds one account's IAM data in memory and runs
// Grants for every bucket through all pages.
func TestS3BucketGrantsLoad(t *testing.T) {
	if os.Getenv("BATON_AWS_LOAD_TEST") != "1" {
		t.Skip("set BATON_AWS_LOAD_TEST=1 to run the synthetic S3 grants load test")
	}
	const (
		nRoles, nAdmin, nUsers, nGroups, nBuckets = 2000, 200, 1000, 50, 1000
	)
	acct := grantsAcct
	arn := func(kind, name string) string { return fmt.Sprintf("arn:aws:iam::%s:%s/%s", acct, kind, name) }

	groups := make([]iamTypes.GroupDetail, 0, nGroups)
	for i := 0; i < nGroups; i++ {
		name := fmt.Sprintf("g%03d", i)
		g := iamTypes.GroupDetail{Arn: awsSdk.String(arn("group", name)), GroupName: awsSdk.String(name)}
		if i%5 == 0 {
			g.GroupPolicyList = []iamTypes.PolicyDetail{inlinePolicy("p", grantsPolicy("Allow", `"s3:PutObject"`, fmt.Sprintf(`"arn:aws:s3:::bucket-%04d/*"`, i)))}
		}
		groups = append(groups, g)
	}
	users := make([]iamTypes.UserDetail, 0, nUsers)
	for i := 0; i < nUsers; i++ {
		name := fmt.Sprintf("u%05d", i)
		u := iamTypes.UserDetail{
			Arn: awsSdk.String(arn("user", name)), UserName: awsSdk.String(name),
			GroupList: []string{fmt.Sprintf("g%03d", i%nGroups)},
		}
		if i%10 == 0 {
			u.UserPolicyList = []iamTypes.PolicyDetail{inlinePolicy("p", grantsPolicy("Allow", `"s3:PutObject"`, `"*"`))}
		}
		users = append(users, u)
	}
	roles := make([]iamTypes.RoleDetail, 0, nRoles)
	for i := 0; i < nRoles; i++ {
		name := fmt.Sprintf("r%05d", i)
		r := iamTypes.RoleDetail{Arn: awsSdk.String(arn("role", name)), RoleName: awsSdk.String(name)}
		switch {
		case i < nAdmin:
			r.RolePolicyList = []iamTypes.PolicyDetail{inlinePolicy("admin", grantsPolicy("Allow", `"s3:*"`, `"*"`))}
			if i%4 == 0 {
				// Some admin-like roles carry a Deny on one bucket.
				r.RolePolicyList = append(r.RolePolicyList, inlinePolicy("deny", grantsPolicy("Deny", `"s3:PutObject"`, fmt.Sprintf(`"arn:aws:s3:::bucket-%04d/*"`, i))))
			}
		case i%3 == 0:
			r.RolePolicyList = []iamTypes.PolicyDetail{inlinePolicy("one", grantsPolicy("Allow", `"s3:PutObject"`, fmt.Sprintf(`"arn:aws:s3:::bucket-%04d/*"`, i%nBuckets)))}
		case i%3 == 1:
			r.RolePolicyList = []iamTypes.PolicyDetail{inlinePolicy("ro", grantsPolicy("Allow", `"s3:GetObject"`, `"*"`))}
		}
		roles = append(roles, r)
	}
	api := &fakeGrantsIAM{pages: []*iam.GetAccountAuthorizationDetailsOutput{
		{GroupDetailList: groups, UserDetailList: users, RoleDetailList: roles}, {},
	}}
	o := newGrantsSyncer(api)

	buckets := make([]*v2.Resource, 0, nBuckets)
	for i := 0; i < nBuckets; i++ {
		name := fmt.Sprintf("bucket-%04d", i)
		bArn := "arn:aws:s3:::" + name
		r, err := resourceSdk.NewResource(name, resourceTypeS3Bucket, bArn, resourceSdk.WithResourceProfile(map[string]any{
			s3BucketNameProfileField:         name,
			s3BucketARNProfileField:          bArn,
			s3BucketAccountIDProfileField:    acct,
			s3BucketPolicyStatusProfileField: s3BucketPolicyStatusNone,
		}))
		require.NoError(t, err)
		buckets = append(buckets, r)
	}

	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	start := time.Now()
	total, pages := 0, 0
	for _, b := range buckets {
		token := ""
		for {
			grants, out, err := o.Grants(context.Background(), b, resourceSdk.SyncOpAttrs{SyncID: "load", PageToken: pagination.Token{Token: token}})
			require.NoError(t, err)
			total += len(grants)
			pages++
			token = out.NextPageToken
			if token == "" {
				break
			}
		}
	}
	elapsed := time.Since(start)
	runtime.ReadMemStats(&after)
	t.Logf("buckets=%d grants=%d pages=%d elapsed=%s allocated=%.1f MB (total alloc), heap in use after=%.1f MB",
		nBuckets, total, pages, elapsed, float64(after.TotalAlloc-before.TotalAlloc)/1e6, float64(after.HeapAlloc)/1e6)
	require.Positive(t, total)
}
