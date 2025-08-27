package networking

import (
	"context"
	"strings"

	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"sigs.k8s.io/aws-load-balancer-controller/pkg/algorithm"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	ec2sdk "github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/pkg/errors"
	"sigs.k8s.io/aws-load-balancer-controller/pkg/aws/services"
)

// SecurityGroupResolver is responsible for resolving the frontend security groups from the names or IDs
type PrefixList interface {
	// ResolveViaNameOrID resolves security groups from the security group names or the IDs
	ResolveViaName(ctx context.Context, plNames []string) ([]string, error)
}

// NewDefaultSecurityGroupResolver constructs new defaultSecurityGroupResolver.
func NewDefaultPrefixListResolver(ec2Client services.EC2) *defaultPrefixListResolver {
	return &defaultPrefixListResolver{
		ec2Client: ec2Client,
	}
}

// default implementation for SecurityGroupResolver
type defaultPrefixListResolver struct {
	ec2Client services.EC2
}

func (r *defaultPrefixListResolver) ResolveViaName(ctx context.Context, plNames []string) ([]string, error) {
	var resolvePLs []ec2types.PrefixList
	var errMessages []string

	if len(plNames) > 0 {
		pls, err := r.resolveViaPrefixListName(ctx, plNames)
		if err != nil {
			errMessages = append(errMessages, err.Error())
		} else {
			resolvePLs = append(resolvePLs, pls...)
		}
	}

	if len(errMessages) > 0 {
		return nil, errors.Errorf("couldn't find all prefix lists: %s", strings.Join(errMessages, ", "))
	}

	resolvedPLIDs := make([]string, 0, len(resolvePLs))
	for _, pl := range resolvePLs {
		resolvedPLIDs = append(resolvedPLIDs, awssdk.ToString(pl.PrefixListId))
	}

	return resolvedPLIDs, nil
}

func (r *defaultPrefixListResolver) resolveViaPrefixListName(ctx context.Context, plNames []string) ([]ec2types.PrefixList, error) {
	plNames = algorithm.RemoveSliceDuplicates(plNames)

	req := &ec2sdk.DescribePrefixListsInput{
		Filters: []ec2types.Filter{
			{
				Name:   awssdk.String("prefix-list-name"),
				Values: plNames,
			},
		},
	}

	pls, err := r.ec2Client.DescribePrefixListAsList(ctx, req)
	if err != nil {
		return nil, err
	}

	resolvedPLNames := make([]string, 0, len(pls))
	for _, pl := range pls {
		resolvedPLNames = append(resolvedPLNames, awssdk.ToString(pl.PrefixListName))
	}

	if len(plNames) != len(resolvedPLNames) {
		return nil, errors.Errorf("requested names [%s] but found [%s]", strings.Join(plNames, ", "), strings.Join(resolvedPLNames, ", "))
	}

	return pls, nil
}
