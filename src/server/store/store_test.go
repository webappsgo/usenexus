package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestBindAndDatabaseURL(t *testing.T) {
	sqlite := &Store{driver: "sqlite"}
	if got := sqlite.Bind("SELECT ?, ?"); got != "SELECT ?, ?" {
		t.Fatalf("SQLite bind = %q", got)
	}
	postgres := &Store{driver: "pgx"}
	if got := postgres.Bind("SELECT ?, ?"); got != "SELECT $1, $2" {
		t.Fatalf("PostgreSQL bind = %q", got)
	}
	if got := DatabaseURL("db.example.test:5432", "usenexus", "reader", "secret value"); got != "postgres://reader:secret%20value@db.example.test:5432/usenexus" {
		t.Fatalf("database URL = %q", got)
	}
	if got := DatabaseURL("db.example.test", "usenexus", "", ""); got != "postgres://db.example.test/usenexus" {
		t.Fatalf("anonymous database URL = %q", got)
	}
}

func TestGroupUpdateAndDelete(t *testing.T) {
	ctx := context.Background()
	data, err := Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := data.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	group := Group{Name: "comp.lifecycle", Description: "initial", Visibility: "public", Posting: "open"}
	if err := data.CreateGroup(ctx, group); err != nil {
		t.Fatal(err)
	}
	group, err = data.GroupByName(ctx, group.Name)
	if err != nil {
		t.Fatal(err)
	}
	if group.DefaultDeliveryMode != "realtime" {
		t.Fatalf("default group delivery mode = %q, want realtime", group.DefaultDeliveryMode)
	}
	if !group.NotifyRejections {
		t.Fatal("group rejection notifications defaulted to disabled")
	}
	group.Description = "updated"
	group.Visibility = "private"
	group.Posting = "moderated"
	group.Peering = false
	group.DefaultDeliveryMode = "digest"
	group.NotifyRejections = false
	group.Name = "comp.lifecycle.renamed"
	if err := data.UpdateGroup(ctx, group); err != nil {
		t.Fatal(err)
	}
	if _, err := data.GroupByName(ctx, "comp.lifecycle"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("renamed group retained its old name: %v", err)
	}
	updated, err := data.GroupByName(ctx, group.Name)
	if err != nil || updated.Description != group.Description || updated.Visibility != group.Visibility || updated.Posting != group.Posting || updated.Peering || updated.DefaultDeliveryMode != "digest" || updated.NotifyRejections {
		t.Fatalf("updated group = %+v, %v", updated, err)
	}
	for _, statement := range []string{
		`INSERT INTO subscriptions (id, user_id, group_id) VALUES ('subscription', 'user', ?)`,
		`INSERT INTO digest_queue (id, message_id, group_id, user_id) VALUES ('digest', 'message', ?, 'user')`,
		`INSERT INTO group_articles (group_id, message_id, article_number) VALUES (?, 'message', 1)`,
		`INSERT INTO moderation_queue (id, group_id, message_id) VALUES ('moderation', ?, 'message')`,
	} {
		db := data.serverWriteDB
		if strings.Contains(statement, "subscriptions") || strings.Contains(statement, "digest_queue") {
			db = data.usersWriteDB
		}
		if _, err := db.ExecContext(ctx, data.Bind(statement), group.ID); err != nil {
			t.Fatal(err)
		}
	}
	if err := data.DeleteGroup(ctx, group.Name); err != nil {
		t.Fatal(err)
	}
	if _, err := data.GroupByName(ctx, group.Name); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("deleted group lookup error = %v", err)
	}
	for _, table := range []string{"subscriptions", "digest_queue", "group_articles", "moderation_queue"} {
		var count int
		db := data.serverWriteDB
		if table == "subscriptions" || table == "digest_queue" {
			db = data.usersWriteDB
		}
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+table+` WHERE group_id = ?`, group.ID).Scan(&count); err != nil || count != 0 {
			t.Fatalf("deleted group retained %s rows: count=%d err=%v", table, count, err)
		}
	}
}

func TestSubscriptionRemovalDeletesQueuedDigests(t *testing.T) {
	ctx := context.Background()
	data, err := Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := data.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	if err := data.CreateUser(ctx, User{Username: "digest-cleanup", Email: "digest-cleanup@example.test", PasswordHash: "unused", Verified: true}); err != nil {
		t.Fatal(err)
	}
	user, err := data.UserByUsername(ctx, "digest-cleanup")
	if err != nil {
		t.Fatal(err)
	}
	if err := data.CreateGroup(ctx, Group{Name: "comp.digest-cleanup", Visibility: "public", Posting: "open"}); err != nil {
		t.Fatal(err)
	}
	group, err := data.GroupByName(ctx, "comp.digest-cleanup")
	if err != nil {
		t.Fatal(err)
	}
	if err := data.Write(ctx, UsersOwner, func(ctx context.Context, tx WriteTx) error {
		if _, err := tx.ExecContext(ctx, data.Bind(`INSERT INTO subscriptions (id, user_id, group_id, delivery_mode, confirmed) VALUES (?, ?, ?, 'digest', 1)`), "subscription-one", user.ID, group.ID); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, data.Bind(`INSERT INTO digest_queue (id, message_id, group_id, user_id) VALUES ('digest-one', '<one@example.test>', ?, ?)`), group.ID, user.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := data.DeleteSubscription(ctx, user.ID, group.ID); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := data.usersWriteDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM digest_queue WHERE user_id = ? AND group_id = ?`, user.ID, group.ID).Scan(&count); err != nil || count != 0 {
		t.Fatalf("unsubscribed digest items = %d, error %v", count, err)
	}
	if err := data.Write(ctx, UsersOwner, func(ctx context.Context, tx WriteTx) error {
		if _, err := tx.ExecContext(ctx, data.Bind(`INSERT INTO subscriptions (id, user_id, group_id, delivery_mode, confirmed) VALUES (?, ?, ?, 'digest', 1)`), "subscription-three", user.ID, group.ID); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, data.Bind(`INSERT INTO digest_queue (id, message_id, group_id, user_id) VALUES ('digest-three', '<three@example.test>', ?, ?)`), group.ID, user.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := data.DeleteSubscriptionByID(ctx, "subscription-three"); err != nil {
		t.Fatal(err)
	}
	if err := data.usersWriteDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM digest_queue WHERE user_id = ? AND group_id = ?`, user.ID, group.ID).Scan(&count); err != nil || count != 0 {
		t.Fatalf("removed member digest items = %d, error %v", count, err)
	}
}

func TestSchedulerPersistenceAndHistoryRetention(t *testing.T) {
	ctx := context.Background()
	data, err := Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := data.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	})
	task := SchedulerTask{ID: "backup_daily", Name: "Daily backup", TaskType: "global", Enabled: true, Schedule: "0 2 * * *", NextRun: 100}
	if err := data.SaveSchedulerTask(ctx, task); err != nil {
		t.Fatal(err)
	}
	tasks, err := data.SchedulerTasks(ctx)
	if err != nil || len(tasks) != 1 || tasks[0].ID != task.ID || !tasks[0].Enabled || tasks[0].NextRun != 100 {
		t.Fatalf("saved scheduler tasks = %+v, %v", tasks, err)
	}
	if err := data.SaveSchedulerTask(ctx, SchedulerTask{ID: task.ID, Name: "Renamed", TaskType: "global", Enabled: true, Schedule: "@every 10m", NextRun: 200}); err != nil {
		t.Fatal(err)
	}
	tasks, err = data.SchedulerTasks(ctx)
	if err != nil || len(tasks) != 1 || tasks[0].Name != "Renamed" || tasks[0].Schedule != "@every 10m" {
		t.Fatalf("updated scheduler task = %+v, %v", tasks, err)
	}
	if err := data.SaveSchedulerTask(ctx, SchedulerTask{ID: task.ID, Name: "Renamed", TaskType: "global", Enabled: false, Schedule: "@every 10m", NextRun: 200}); err != nil {
		t.Fatal(err)
	}
	tasks, err = data.SchedulerTasks(ctx)
	if err != nil || len(tasks) != 1 || tasks[0].Enabled {
		t.Fatalf("disabled scheduler task = %+v, %v", tasks, err)
	}
	if err := data.SaveSchedulerTask(ctx, SchedulerTask{ID: task.ID, Name: "Renamed", TaskType: "global", Enabled: true, Schedule: "@every 10m", NextRun: 200}); err != nil {
		t.Fatal(err)
	}

	var newestID int64
	for index := int64(1); index <= 101; index++ {
		startedAt := 1000 + index
		runID, acquired, err := data.StartSchedulerRun(ctx, task.ID, "node-a", startedAt, startedAt-300)
		if err != nil || !acquired {
			t.Fatalf("start scheduler run %d = %v, %v", index, acquired, err)
		}
		if _, acquired, err := data.StartSchedulerRun(ctx, task.ID, "node-b", startedAt, startedAt-300); err != nil || acquired {
			t.Fatalf("duplicate scheduler lock %d = %v, %v", index, acquired, err)
		}
		status, message := "success", ""
		if index == 101 {
			status, message = "failed", "sample failure"
		}
		if err := data.FinishSchedulerRun(ctx, runID, task.ID, "node-a", status, message, startedAt, startedAt+2); err != nil {
			t.Fatal(err)
		}
		newestID = runID
	}
	stored, err := data.SchedulerTasks(ctx)
	if err != nil || len(stored) != 1 || stored[0].FailCount != 1 || stored[0].RunCount != 100 || stored[0].LastStatus != "failed" || stored[0].LastError != "sample failure" || stored[0].LockedBy != "" {
		t.Fatalf("scheduler task result = %+v, %v", stored, err)
	}
	history, err := data.SchedulerHistory(ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(history) != 100 {
		t.Fatalf("scheduler history length = %d, want 100", len(history))
	}
	if history[0].ID != newestID || history[0].Status != "failed" || history[0].Error != "sample failure" || history[0].DurationMS != 2000 {
		t.Fatalf("newest scheduler history = %+v", history[0])
	}
	localTask := SchedulerTask{ID: "session_cleanup", Name: "Session cleanup", TaskType: "local", Enabled: true, Schedule: "@every 15m"}
	if err := data.SaveSchedulerTask(ctx, localTask); err != nil {
		t.Fatal(err)
	}
	firstRun, acquired, err := data.StartSchedulerRun(ctx, localTask.ID, "node-a", 2000, 1700)
	if err != nil || !acquired {
		t.Fatalf("first local run = %v, %v", acquired, err)
	}
	secondRun, acquired, err := data.StartSchedulerRun(ctx, localTask.ID, "node-b", 2000, 1700)
	if err != nil || !acquired {
		t.Fatalf("second local run = %v, %v", acquired, err)
	}
	if err := data.FinishSchedulerRun(ctx, firstRun, localTask.ID, "node-a", "success", "", 2000, 2001); err != nil {
		t.Fatal(err)
	}
	if err := data.FinishSchedulerRun(ctx, secondRun, localTask.ID, "node-b", "success", "", 2000, 2001); err != nil {
		t.Fatal(err)
	}
}

func TestInterruptSchedulerRunsMarksHistoryAndReleasesLock(t *testing.T) {
	ctx := context.Background()
	data, err := Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := data.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	})
	if err := data.SaveSchedulerTask(ctx, SchedulerTask{ID: "long_task", Name: "Long task", TaskType: "global", Enabled: true, Schedule: "@every 1h"}); err != nil {
		t.Fatal(err)
	}
	startedAt := time.Now().Unix()
	runID, acquired, err := data.StartSchedulerRun(ctx, "long_task", "node-a", startedAt, startedAt-300)
	if err != nil || !acquired {
		t.Fatalf("start long task = acquired %v, err %v", acquired, err)
	}
	finishedAt := startedAt + 9
	if err := data.InterruptSchedulerRuns(ctx, "node-a", finishedAt, "shutdown timeout exceeded"); err != nil {
		t.Fatal(err)
	}
	tasks, err := data.SchedulerTasks(ctx)
	if err != nil || len(tasks) != 1 || tasks[0].LastStatus != "interrupted" || tasks[0].LastError != "shutdown timeout exceeded" || tasks[0].LockedBy != "" {
		t.Fatalf("interrupted task state = %+v, err %v", tasks, err)
	}
	history, err := data.SchedulerHistory(ctx, "long_task")
	if err != nil || len(history) != 1 || history[0].ID != runID || history[0].Status != "interrupted" || history[0].DurationMS != 9000 {
		t.Fatalf("interrupted run history = %+v, err %v", history, err)
	}
}

func TestOutboundDeliveryRetryBoundsPersistedError(t *testing.T) {
	ctx := context.Background()
	data, err := Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := data.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	})
	if _, err := data.usersWriteDB.ExecContext(ctx, `INSERT INTO outbound_deliveries (id, message_id, group_id, user_id) VALUES ('delivery', '<retry@example.test>', 'group', 'user')`); err != nil {
		t.Fatal(err)
	}
	longError := strings.Repeat("x", 501)
	next := time.Now().Add(time.Hour)
	if err := data.RetryOutboundDelivery(ctx, "delivery", -1, next, longError); err != nil {
		t.Fatal(err)
	}
	var attempts, errorLength int
	if err := data.usersWriteDB.QueryRowContext(ctx, `SELECT attempts, LENGTH(last_error) FROM outbound_deliveries WHERE id = 'delivery'`).Scan(&attempts, &errorLength); err != nil {
		t.Fatal(err)
	}
	if attempts != 1 || errorLength != 500 {
		t.Fatalf("retry state = attempts %d, error length %d; want 1 and 500", attempts, errorLength)
	}
	if err := data.RetryOutboundDelivery(ctx, "missing", 0, next, "failed"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("retry missing delivery error = %v", err)
	}
}

func TestSQLiteStoreCRUD(t *testing.T) {
	ctx := context.Background()
	store, err := Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("close SQLite store: %v", err)
		}
	})
	if hasAdmin, err := store.HasAdmin(ctx); err != nil || hasAdmin {
		t.Fatalf("initial admin state = %v, %v", hasAdmin, err)
	}
	for _, group := range []Group{
		{Name: "comp.public", Description: "Public", Visibility: "public", Posting: "open"},
		{Name: "comp.private", Description: "Private", Visibility: "private", Posting: "open"},
	} {
		if err := store.CreateGroup(ctx, group); err != nil {
			t.Fatal(err)
		}
	}
	groups, err := store.ListGroups(ctx)
	if err != nil || len(groups) != 2 {
		t.Fatalf("listed groups = %d, %v", len(groups), err)
	}
	publicGroup, err := store.PublicGroup(ctx, "comp.public")
	if err != nil || publicGroup.Visibility != "public" {
		t.Fatalf("public group = %+v, %v", publicGroup, err)
	}
	if _, err := store.PublicGroup(ctx, "comp.private"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("private group lookup error = %v", err)
	}
	bodyPath := filepath.Join(t.TempDir(), "article.eml")
	body := []byte("From: reader@example.test\r\nSubject: Stored test\r\nMessage-ID: <stored@example.test>\r\n\r\nArticle body\r\n")
	if err := os.WriteFile(bodyPath, body, 0600); err != nil {
		t.Fatal(err)
	}
	groupID := publicGroup.ID
	if _, err := store.serverWriteDB.ExecContext(ctx, `INSERT INTO articles (message_id, subject, sender, body_path, headers, origin, state) VALUES (?, ?, ?, ?, ?, ?, 'active')`, "<stored@example.test>", "Stored test", "reader@example.test", bodyPath, string(body), "nntp"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.serverWriteDB.ExecContext(ctx, `INSERT INTO group_articles (group_id, message_id, article_number) VALUES (?, ?, 1)`, groupID, "<stored@example.test>"); err != nil {
		t.Fatal(err)
	}
	for number := 2; number <= 101; number++ {
		messageID := fmt.Sprintf("<stored-%d@example.test>", number)
		if _, err := store.serverWriteDB.ExecContext(ctx, `INSERT INTO articles (message_id, body_path, origin, state) VALUES (?, ?, ?, 'active')`, messageID, bodyPath, "nntp"); err != nil {
			t.Fatal(err)
		}
		if _, err := store.serverWriteDB.ExecContext(ctx, `INSERT INTO group_articles (group_id, message_id, article_number) VALUES (?, ?, ?)`, groupID, messageID, number); err != nil {
			t.Fatal(err)
		}
	}
	articles, err := store.ListArticles(ctx, "comp.public", 50)
	if err != nil || len(articles) != 50 || articles[0].Number != 101 {
		t.Fatalf("listed articles = %+v, %v", articles, err)
	}
	articles, err = store.ListArticles(ctx, "comp.public", -1)
	if err != nil || len(articles) != 101 || articles[0].Number != 101 {
		t.Fatalf("listed all articles = %d, %v", len(articles), err)
	}
	article, articleBody, err := store.PublicArticle(ctx, "<stored@example.test>")
	if err != nil || article.Group != "comp.public" || string(articleBody) != string(body) {
		t.Fatalf("public article = %+v, %q, %v", article, articleBody, err)
	}
	byNumber, numberBody, err := store.ArticleByNumber(ctx, "comp.public", 1)
	if err != nil || byNumber.MessageID != article.MessageID || string(numberBody) != string(body) {
		t.Fatalf("article by number = %+v, %v", byNumber, err)
	}
	byID, err := store.ArticleByMessageID(ctx, "<stored@example.test>")
	if err != nil || byID.Number != 1 {
		t.Fatalf("article by Message-ID = %+v, %v", byID, err)
	}
	if _, _, err := store.PublicArticle(ctx, "<missing@example.test>"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("missing article error = %v", err)
	}
	if _, _, err := store.ArticleByNumber(ctx, "comp.public", 102); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("missing article number error = %v", err)
	}
	if _, err := store.ArticleByMessageID(ctx, "<missing@example.test>"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("missing Message-ID error = %v", err)
	}
	if _, err := store.UserCredentialByUsername(ctx, "missing"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("missing user error = %v", err)
	}
	if _, err := store.usersWriteDB.ExecContext(ctx, `INSERT INTO users (id, username, email, password_hash, verified, suspended) VALUES (?, ?, ?, ?, 1, 0)`, "user-1", "reader", "reader@example.test", "hash"); err != nil {
		t.Fatal(err)
	}
	credential, err := store.UserCredentialByUsername(ctx, "reader")
	if err != nil || credential.PasswordHash != "hash" || !credential.Verified || credential.Suspended {
		t.Fatalf("user credential = %+v, %v", credential, err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestAdminSessionAndRecoveryKeyFlows(t *testing.T) {
	ctx := context.Background()
	store, err := Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("close SQLite store: %v", err)
		}
	})
	admin := Admin{Username: "primary", Email: "primary@example.test", PasswordHash: "argon-hash"}
	if err := store.CreatePrimaryAdmin(ctx, admin); err != nil {
		t.Fatal(err)
	}
	if hasAdmin, err := store.HasAdmin(ctx); err != nil || !hasAdmin {
		t.Fatalf("admin state = %v, %v", hasAdmin, err)
	}
	byName, err := store.AdminByUsername(ctx, "primary")
	if err != nil {
		t.Fatal(err)
	}
	byID, err := store.AdminByID(ctx, byName.ID)
	if err != nil || byID.Email != admin.Email {
		t.Fatalf("admin lookup = %+v, %v", byID, err)
	}
	if err := store.SetAdminTOTP(ctx, byName.ID, []byte("temporary-secret")); err != nil {
		t.Fatal(err)
	}
	if err := store.EnableAdminTOTP(ctx, byName.ID, []byte("encrypted-secret"), []string{"old-key"}); err != nil {
		t.Fatal(err)
	}
	if err := store.ReplaceRecoveryKeys(ctx, byName.ID, []string{"key-one", "key-two"}); err != nil {
		t.Fatal(err)
	}
	if consumed, err := store.ConsumeRecoveryKey(ctx, byName.ID, "key-one"); err != nil || !consumed {
		t.Fatalf("first recovery key use = %v, %v", consumed, err)
	}
	if consumed, err := store.ConsumeRecoveryKey(ctx, byName.ID, "key-one"); err != nil || consumed {
		t.Fatalf("replayed recovery key use = %v, %v", consumed, err)
	}
	if err := store.CreateAdmin(ctx, Admin{Username: "secondary", Email: "secondary@example.test", PasswordHash: "argon-hash"}); err != nil {
		t.Fatal(err)
	}
	if err := store.CreatePrimaryAdmin(ctx, Admin{Username: "second-primary", Email: "second@example.test", PasswordHash: "argon-hash"}); err == nil {
		t.Fatal("second primary administrator was accepted")
	}
	session := Session{TokenHash: "token-hash", AdminID: byName.ID, CSRFHash: "csrf-hash", ExpiresAt: time.Now().Add(time.Hour)}
	if err := store.CreateSession(ctx, session); err != nil {
		t.Fatal(err)
	}
	storedSession, err := store.SessionByToken(ctx, session.TokenHash)
	if err != nil || storedSession.AdminID != byName.ID || storedSession.CSRFHash != session.CSRFHash {
		t.Fatalf("session lookup = %+v, %v", storedSession, err)
	}
	if err := store.DeleteSession(ctx, session.TokenHash); err != nil {
		t.Fatal(err)
	}
	if _, err := store.SessionByToken(ctx, session.TokenHash); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("deleted session lookup error = %v", err)
	}
	if _, err := store.AdminByUsername(ctx, "missing"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("missing admin lookup error = %v", err)
	}
	if err := store.SetAdminTOTP(ctx, "missing", []byte("secret")); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("missing admin TOTP error = %v", err)
	}
}
