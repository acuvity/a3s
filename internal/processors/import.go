package processors

import (
	"fmt"
	"net/http"

	"go.acuvity.ai/a3s/pkgs/api"
	"go.acuvity.ai/a3s/pkgs/authorizer"
	"go.acuvity.ai/a3s/pkgs/bearermanip"
	"go.acuvity.ai/a3s/pkgs/importing"
	"go.acuvity.ai/a3s/pkgs/permissions"
	"go.acuvity.ai/a3s/pkgs/sharder"
	"go.acuvity.ai/a3s/pkgs/token"
	"go.acuvity.ai/bahamut"
	"go.acuvity.ai/elemental"
	"go.acuvity.ai/manipulate"
)

// A ImportProcessor is a bahamut processor for Import.
type ImportProcessor struct {
	bmanipMaker bearermanip.MakerFunc
	sm          manipulate.Manipulator
	authz       authorizer.Authorizer
	hasher      sharder.Hasher
}

// NewImportProcessor returns a new ImportProcessor .
func NewImportProcessor(bmanipMaker bearermanip.MakerFunc, sm manipulate.Manipulator, authz authorizer.Authorizer, hasher sharder.Hasher) *ImportProcessor {
	return &ImportProcessor{
		bmanipMaker: bmanipMaker,
		sm:          sm,
		authz:       authz,
		hasher:      hasher,
	}
}

// ProcessCreate handles the creates requests for HTTPSource.
func (p *ImportProcessor) ProcessCreate(bctx bahamut.Context) error {

	req := bctx.InputData().(*api.Import)
	ns := bctx.Request().Namespace

	// Objects are written through the API, whose processors validate them.
	bctx.SetTransientValidationDelegated(true)

	values := []elemental.Identifiables{
		req.LDAPSources,
		req.OIDCSources,
		req.A3SSources,
		req.MTLSSources,
		req.HTTPSources,
		req.Authorizations,
		req.SAMLSources,
		req.OAuth2Sources,
		req.EntraSources,
	}

	restrictions, err := permissions.GetRestrictions(token.FromRequest(bctx.Request()))
	if err != nil {
		return err
	}

	for _, lst := range values {

		if len(lst.List()) == 0 {
			continue
		}

		for _, perm := range []string{"retrieve-many", "create", "delete"} {
			ok, err := p.authz.CheckAuthorization(
				bctx.Context(),
				bctx.Claims(),
				perm,
				ns,
				lst.Identity().Category,
				authorizer.OptionCheckRestrictions(restrictions),
				authorizer.OptionCheckSourceIP(bctx.Request().ClientIP),
			)
			if err != nil {
				return err
			}
			if !ok {
				return elemental.NewError(
					"Permission Denied",
					fmt.Sprintf("You don't have the permission to '%s' on '%s'", perm, lst.Identity().Category),
					"a3s:import",
					http.StatusForbidden,
				)
			}
		}
	}

	updateMode := bctx.Request().Parameters.Get("mode").StringValue() == "Update"
	deleteMode := bctx.Request().Parameters.Get("delete").BoolValue()
	if deleteMode && updateMode {
		return elemental.NewError(
			"Bad Request",
			"Mode cannot be both 'update' and 'delete'",
			"a3s:import",
			http.StatusBadRequest,
		)
	}

	for _, lst := range values {

		// if len(lst.List()) == 0 {
		// 	continue
		// }

		if err := importing.Import(
			bctx.Context(),
			api.Manager(),
			p.bmanipMaker(bctx),
			p.sm,
			ns,
			req.Label,
			lst,
			deleteMode,
			updateMode,
			p.hasher,
			importing.OptionTransientValidationDelegated(),
		); err != nil {
			return err
		}
	}

	return nil
}
