package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
)

type ServerRole struct {
	ID          int64     `json:"id"`
	Name        string    `json:"name"`
	Permissions []string  `json:"permissions"`
	Builtin     bool      `json:"builtin"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

var ErrReplacementRoleNotFound = errors.New("replacement role does not exist")

var builtinRolePermissions = map[string][]string{"admin": {"read", "write", "delete", "moderate"}, "moderator": {"read", "write", "moderate"}, "user": {"read"}}

func ensureUserRoleIDs(ctx context.Context, db *sql.DB, driver string) error {
	exists, err := tableColumnExists(ctx, db, driver, "users", "role_id")
	if err != nil {
		return fmt.Errorf("inspect users.role_id: %w", err)
	}
	if !exists {
		if _, err := db.ExecContext(ctx, addColumnSQL(driver, "users", "role_id", `INTEGER NOT NULL DEFAULT 3`)); err != nil && !isDuplicateColumnError(err) {
			return fmt.Errorf("add users.role_id: %w", err)
		}
	}
	for _, name := range []string{"admin", "moderator", "user"} {
		permissions := builtinRolePermissions[name]
		encoded, _ := json.Marshal(permissions)
		if _, err := db.ExecContext(ctx, bindFor(driver, `INSERT INTO server_roles(name, permissions_json, builtin) VALUES (?, ?, 1) ON CONFLICT(name) DO NOTHING`), name, string(encoded)); err != nil {
			return fmt.Errorf("seed built-in role %s: %w", name, err)
		}
	}
	for _, name := range []string{"admin", "moderator", "user"} {
		if _, err := db.ExecContext(ctx, bindFor(driver, `UPDATE users SET role_id = (SELECT id FROM server_roles WHERE name = ?) WHERE role = ? AND role_id = 3`), name, name); err != nil {
			return fmt.Errorf("map existing %s users to role ID: %w", name, err)
		}
	}
	if _, err := db.ExecContext(ctx, bindFor(driver, `UPDATE users SET role_id = (SELECT id FROM server_roles WHERE name = 'user') WHERE role_id = 3 AND role <> 'user'`)); err != nil {
		return fmt.Errorf("map legacy user roles: %w", err)
	}
	return nil
}

func (s *Store) SeedCustomServerRoles(ctx context.Context, definitions map[string][]string) error {
	names := make([]string, 0, len(definitions))
	for name := range definitions {
		if _, builtin := builtinRolePermissions[name]; !builtin {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	for _, name := range names {
		name, encoded, err := normalizeRole(name, definitions[name])
		if err != nil {
			return err
		}
		if _, err := s.execWriteUsers(ctx, s.Bind(`INSERT INTO server_roles(name, permissions_json, builtin) VALUES (?, ?, 0) ON CONFLICT(name) DO NOTHING`), name, encoded); err != nil {
			return fmt.Errorf("seed custom role %s: %w", name, err)
		}
	}
	return nil
}

func (s *Store) SetDefaultUserRole(ctx context.Context, name string) error {
	var id int64
	if err := s.usersRead().QueryRowContext(ctx, s.Bind(`SELECT id FROM server_roles WHERE name = ?`), name).Scan(&id); err != nil {
		return fmt.Errorf("default regular-user role does not exist: %w", err)
	}
	s.defaultUserRole = name
	s.defaultUserRoleID = id
	return nil
}

func (s *Store) defaultUserRoleName(ctx context.Context) (string, error) {
	if s.defaultUserRoleID > 0 {
		var name string
		if err := s.usersRead().QueryRowContext(ctx, s.Bind(`SELECT name FROM server_roles WHERE id = ?`), s.defaultUserRoleID).Scan(&name); err != nil {
			return "", err
		}
		return name, nil
	}
	if s.defaultUserRole != "" {
		return s.defaultUserRole, nil
	}
	return "user", nil
}

func bindFor(driver, query string) string {
	return (&Store{driver: driver}).Bind(query)
}

func (s *Store) ServerRoles(ctx context.Context) ([]ServerRole, error) {
	rows, err := s.usersRead().QueryContext(ctx, s.Bind(`SELECT id, name, permissions_json, builtin, created_at, updated_at FROM server_roles ORDER BY name`))
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	roles := make([]ServerRole, 0)
	for rows.Next() {
		var role ServerRole
		var permissions string
		var builtin int
		if err := rows.Scan(&role.ID, &role.Name, &permissions, &builtin, &role.CreatedAt, &role.UpdatedAt); err != nil {
			return nil, err
		}
		role.Builtin = builtin != 0
		if err := json.Unmarshal([]byte(permissions), &role.Permissions); err != nil {
			return nil, err
		}
		roles = append(roles, role)
	}
	return roles, rows.Err()
}

var roleSlugPattern = regexp.MustCompile(`^[a-z][a-z0-9_-]{1,63}$`)

func normalizeRole(name string, permissions []string) (string, string, error) {
	name = strings.ToLower(strings.TrimSpace(name))
	if !roleSlugPattern.MatchString(name) {
		return "", "", fmt.Errorf("role name must be a lowercase slug")
	}
	allowed := map[string]bool{"read": true, "write": true, "delete": true, "moderate": true}
	seen := make(map[string]bool, len(permissions))
	for _, permission := range permissions {
		if !allowed[permission] || seen[permission] {
			return "", "", fmt.Errorf("role permissions must be unique canonical permissions")
		}
		seen[permission] = true
	}
	sort.Strings(permissions)
	encoded, err := json.Marshal(permissions)
	return name, string(encoded), err
}

func (s *Store) CreateServerRole(ctx context.Context, name string, permissions []string) (ServerRole, error) {
	name, encoded, err := normalizeRole(name, permissions)
	if err != nil {
		return ServerRole{}, err
	}
	result, err := s.execWriteUsers(ctx, s.Bind(`INSERT INTO server_roles(name, permissions_json, builtin) VALUES (?, ?, 0)`), name, encoded)
	if err != nil {
		return ServerRole{}, err
	}
	id, err := result.LastInsertId()
	if err != nil {
		return ServerRole{}, err
	}
	return s.ServerRoleByID(ctx, id)
}

func (s *Store) ServerRoleByID(ctx context.Context, id int64) (ServerRole, error) {
	var role ServerRole
	var encoded string
	var builtin int
	err := s.usersRead().QueryRowContext(ctx, s.Bind(`SELECT id, name, permissions_json, builtin, created_at, updated_at FROM server_roles WHERE id = ?`), id).Scan(&role.ID, &role.Name, &encoded, &builtin, &role.CreatedAt, &role.UpdatedAt)
	if err != nil {
		return ServerRole{}, err
	}
	role.Builtin = builtin != 0
	if err := json.Unmarshal([]byte(encoded), &role.Permissions); err != nil {
		return ServerRole{}, err
	}
	return role, nil
}

func (s *Store) UpdateServerRole(ctx context.Context, id int64, name string, permissions []string) error {
	role, err := s.ServerRoleByID(ctx, id)
	if err != nil {
		return err
	}
	if role.Builtin {
		return fmt.Errorf("built-in roles are immutable")
	}
	name, encoded, err := normalizeRole(name, permissions)
	if err != nil {
		return err
	}
	_, err = s.execWriteUsers(ctx, s.Bind(`UPDATE server_roles SET name = ?, permissions_json = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND builtin = 0`), name, encoded, id)
	return err
}

func (s *Store) DeleteServerRole(ctx context.Context, id, replacementID int64) error {
	tx, err := s.beginWrite(ctx, UsersOwner)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var builtin int
	if err := tx.QueryRowContext(ctx, s.Bind(`SELECT builtin FROM server_roles WHERE id = ?`), id).Scan(&builtin); err != nil {
		return err
	}
	if builtin != 0 || replacementID == id {
		return fmt.Errorf("built-in role or same replacement role")
	}
	var replacementName string
	if err := tx.QueryRowContext(ctx, s.Bind(`SELECT name FROM server_roles WHERE id = ?`), replacementID).Scan(&replacementName); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrReplacementRoleNotFound
		}
		return err
	}
	if _, err := tx.ExecContext(ctx, s.Bind(`UPDATE users SET role = ?, role_id = ? WHERE role_id = ?`), replacementName, replacementID, id); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM server_roles WHERE id = ? AND builtin = 0`), id); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if s.defaultUserRoleID == id {
		s.defaultUserRoleID, s.defaultUserRole = replacementID, replacementName
	}
	return nil
}

func (s *Store) SetUserServerRole(ctx context.Context, userID, roleName string) error {
	tx, err := s.beginWrite(ctx, UsersOwner)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var roleID int64
	if err := tx.QueryRowContext(ctx, s.Bind(`SELECT id FROM server_roles WHERE name = ?`), roleName).Scan(&roleID); err != nil {
		return err
	}
	result, err := tx.ExecContext(ctx, s.Bind(`UPDATE users SET role = ?, role_id = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?`), roleName, roleID, userID)
	if err != nil {
		return err
	}
	if err := requireOneRow(result); err != nil {
		return err
	}
	return tx.Commit()
}
