package orgs

import (
	"context"
	"errors"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	// ErrIdentityConflict: the email is already linked to a different Zer0 identity.
	ErrIdentityConflict = errors.New("email linked to another zer0 identity")
	// ErrOrgNotFound: the mapped org does not exist.
	ErrOrgNotFound = errors.New("mapped org not found")
)

// noPassword is stored as password_hash (NOT NULL) for users created by Zer0
// sign-in. router0 has no password login; it is not a bcrypt hash either way.
const noPassword = "!zer0-sign-in"

// Zer0Identity is a verified Zer0 sign-in, already mapped to router0 terms.
type Zer0Identity struct {
	Tenant, Sub, Email string
	OrgID              string // router0 org the tenant maps to
	OrgRole            string // RoleAdmin or RoleMember (from the Zer0 role)
}

// Zer0User is the router0 user a Zer0 sign-in resolved to.
type Zer0User struct {
	ID, Email, Role, Status string // Role = platform role (user|admin)
	Org                     Org
	Created                 bool
	OwnOrg                  bool // signed in to the user's own org, not the one the tenant maps to
}

// ProvisionZer0User finds or creates the router0 user for a verified Zer0 sign-in
// and puts it in the mapped org with the mapped role, in one transaction:
//
//   - find by (tenant, sub); else by email (and link it); else create (no password);
//   - a disabled user gets ErrUserDisabled;
//   - no membership: join the org with id.OrgRole; membership in another org:
//     sign in to that org with the role held there (OwnOrg); same org: the role
//     follows Zer0 (id.OrgRole), except an owner stays owner.
func ProvisionZer0User(ctx context.Context, pool *pgxpool.Pool, id Zer0Identity) (Zer0User, error) {
	email := strings.ToLower(strings.TrimSpace(id.Email))
	var u Zer0User
	err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		u = Zer0User{}
		var orgName string
		if err := tx.QueryRow(ctx, `SELECT name FROM orgs WHERE id = $1`, id.OrgID).Scan(&orgName); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrOrgNotFound
			}
			return err
		}

		err := tx.QueryRow(ctx,
			`SELECT id::text, email, role, status FROM users WHERE zer0_tenant = $1 AND zer0_sub = $2 FOR UPDATE`,
			id.Tenant, id.Sub).Scan(&u.ID, &u.Email, &u.Role, &u.Status)
		switch {
		case err == nil:
			if u.Email != email {
				if _, err := tx.Exec(ctx, `UPDATE users SET email = $2, updated_at = NOW() WHERE id = $1`, u.ID, email); err != nil {
					if isUnique(err) {
						return ErrIdentityConflict
					}
					return err
				}
				u.Email = email
			}
		case errors.Is(err, pgx.ErrNoRows):
			var linkedSub *string
			err = tx.QueryRow(ctx,
				`SELECT id::text, email, role, status, zer0_sub FROM users WHERE email = $1 FOR UPDATE`,
				email).Scan(&u.ID, &u.Email, &u.Role, &u.Status, &linkedSub)
			switch {
			case err == nil:
				if linkedSub != nil {
					return ErrIdentityConflict
				}
				if _, err := tx.Exec(ctx, `UPDATE users SET zer0_tenant = $2, zer0_sub = $3, updated_at = NOW() WHERE id = $1`,
					u.ID, id.Tenant, id.Sub); err != nil {
					return err
				}
			case errors.Is(err, pgx.ErrNoRows):
				err = tx.QueryRow(ctx,
					`INSERT INTO users (email, password_hash, role, status, zer0_tenant, zer0_sub)
					 VALUES ($1, $2, 'user', 'active', $3, $4)
					 RETURNING id::text, email, role, status`,
					email, noPassword, id.Tenant, id.Sub).Scan(&u.ID, &u.Email, &u.Role, &u.Status)
				if err != nil {
					if isUnique(err) {
						return ErrIdentityConflict
					}
					return err
				}
				u.Created = true
			default:
				return err
			}
		default:
			return err
		}
		if u.Status == "disabled" {
			return ErrUserDisabled
		}

		var curOrg, curRole string
		err = tx.QueryRow(ctx, `SELECT org_id::text, role FROM org_members WHERE user_id = $1 FOR UPDATE`, u.ID).Scan(&curOrg, &curRole)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			if err := AddMember(ctx, tx, id.OrgID, u.ID, id.OrgRole); err != nil {
				return err
			}
			curRole = id.OrgRole
		case err != nil:
			return err
		case !strings.EqualFold(curOrg, id.OrgID):
			// Someone who already has their own router0 org (e.g. from before Zer0 sign-in) signs in to that
			// org with the role they hold there: their tokens and keys keep working, and Zer0's role only
			// governs the org the tenant maps to. Zer0 still decided they may use router0 at all.
			if err := tx.QueryRow(ctx, `SELECT name FROM orgs WHERE id = $1`, curOrg).Scan(&orgName); err != nil {
				return err
			}
			u.Org = Org{ID: curOrg, Name: orgName, Role: curRole}
			u.OwnOrg = true
			return nil
		case curRole != RoleOwner && curRole != id.OrgRole:
			if _, err := tx.Exec(ctx, `UPDATE org_members SET role = $3 WHERE org_id = $1 AND user_id = $2`, id.OrgID, u.ID, id.OrgRole); err != nil {
				return err
			}
			curRole = id.OrgRole
		}
		u.Org = Org{ID: id.OrgID, Name: orgName, Role: curRole}
		return nil
	})
	if err != nil {
		return Zer0User{}, err
	}
	return u, nil
}

func isUnique(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}
