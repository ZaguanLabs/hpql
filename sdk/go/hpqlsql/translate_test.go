package hpqlsql

import (
	"strings"
	"testing"
)

func TestTranslateSQL(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "select with placeholders and offset",
			in:   "SELECT id, name FROM `repository` WHERE owner_id = ? AND name LIKE ? ORDER BY id ASC LIMIT 10 OFFSET 20",
			want: "GET `repository` WHERE owner_id = $p1 AND name LIKE $p2 ORDER BY id ASC LIMIT 10 OFFSET 20 SELECT id, name",
		},
		{
			name: "select distinct",
			in:   "SELECT DISTINCT owner_id FROM `repository` WHERE is_private = ?",
			want: "GET DISTINCT `repository` WHERE is_private = $p1 SELECT owner_id",
		},
		{
			name: "select with inline IN subquery",
			in:   "SELECT name FROM `repository` WHERE id IN (SELECT repo_id FROM `action_run` WHERE status = ?)",
			want: "GET `repository` WHERE id IN (GET `action_run` WHERE status = $p1 SELECT repo_id) SELECT name",
		},
		{
			name: "insert into with placeholders",
			in:   "INSERT INTO `action_task` (`job_id`, `log_filename`) VALUES (?, ?)",
			want: "PUT `action_task` { `job_id`: $p1, `log_filename`: $p2 }",
		},
		{
			name: "update with where and literal question mark",
			in:   "UPDATE `issue` SET title = 'why?' WHERE id = ?",
			want: "UPDATE `issue` WHERE id = $p1 SET title = 'why?'",
		},
		{
			name: "delete from",
			in:   "DELETE FROM `action_artifact` WHERE id = ?",
			want: "DELETE `action_artifact` WHERE id = $p1",
		},
		{
			name: "xorm create table with engine and inline keys",
			in: "CREATE TABLE IF NOT EXISTS `action_run` (" +
				"`id` BIGINT NOT NULL AUTO_INCREMENT, " +
				"`repo_id` BIGINT NOT NULL, " +
				"`title` VARCHAR(255) NULL, " +
				"`is_fork` TINYINT(1) NOT NULL, " +
				"`payload` LONGBLOB NULL, " +
				"PRIMARY KEY (`id`), " +
				"KEY `idx_repo` (`repo_id`), " +
				"UNIQUE KEY `uq_repo_title` (`repo_id`, `title`)" +
				") ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;",
			want: "TABLE IF NOT EXISTS `action_run` { `id` i64 PRIMARY KEY AUTO_INCREMENT, `repo_id` i64, `title` str?, `is_fork` bool, `payload` bytes?, INDEX `idx_repo` (`repo_id`), UNIQUE `uq_repo_title` (`repo_id`, `title`) }",
		},
		{
			name: "create index and unique index",
			in:   "CREATE UNIQUE INDEX IF NOT EXISTS `uq_owner_name` ON `repository` (`owner_id`, `name`);",
			want: "ALTER TABLE `repository` ADD UNIQUE `uq_owner_name` (`owner_id`, `name`)",
		},
		{
			name: "native hpql passthrough",
			in:   "GET users WHERE id = $id SELECT id, email;",
			want: "GET users WHERE id = $id SELECT id, email;",
		},
		{
			name: "mysql limit comma and count(distinct)",
			in:   "SELECT COUNT(DISTINCT publisher_id) AS `count` FROM `release` WHERE repo_id = ? LIMIT 10, 25",
			want: "GET `release` WHERE repo_id = $p1 LIMIT 25 OFFSET 10 SELECT COUNT(DISTINCT publisher_id) AS `count`",
		},
		{
			name: "correlated scalar subquery and implicit comma join",
			in:   "SELECT `label`.id FROM `label` WHERE `label`.num_closed_issues != (SELECT COUNT(*) FROM `issue_label`, `issue` WHERE `issue_label`.label_id = `label`.id AND `issue_label`.issue_id = `issue`.id AND `issue`.is_closed = ?)",
			want: "GET `label` WHERE `label`.num_closed_issues != (GET `issue_label` INNER JOIN `issue` ON true WHERE `issue_label`.label_id = `label`.id AND `issue_label`.issue_id = `issue`.id AND `issue`.is_closed = $p1 SELECT COUNT(*)) SELECT `label`.id",
		},
		{
			name: "derived table join with AS alias and ORDER BY CASE",
			in:   "SELECT * FROM `review` AS `latest` INNER JOIN (SELECT max(id) as id FROM review WHERE issue_id IN (?, ?) GROUP BY issue_id, reviewer_id) `review` ON latest.id = review.id ORDER BY CASE WHEN latest.dismissed = 1 THEN 1 ELSE 0 END ASC",
			want: "GET `review` AS `latest` INNER JOIN (GET review WHERE issue_id IN ($p1, $p2) GROUP BY issue_id, reviewer_id SELECT max(id) as id) `review` ON latest.id = review.id ORDER BY CASE WHEN latest.dismissed = 1 THEN 1 ELSE 0 END ASC SELECT *",
		},
		{
			name: "drop index on table",
			in:   "DROP INDEX `idx_old` ON `repository`",
			want: "ALTER TABLE `repository` DROP INDEX `idx_old`",
		},
		{
			name: "utf8 uppercase expansion does not panic or shift offsets",
			in:   "SELECT 'ɐɐɐ', COUNT(1) FROM `notes` WHERE body = ? AND label = 'COUNT(1)'",
			want: "GET `notes` WHERE body = $p1 AND label = 'COUNT(1)' SELECT 'ɐɐɐ', COUNT(*)",
		},
		{
			name: "update ignores WHERE inside string literal",
			in:   "UPDATE `notes` SET body = 'x WHERE y' WHERE id = ?",
			want: "UPDATE `notes` WHERE id = $p1 SET body = 'x WHERE y'",
		},
		{
			name: "native hpql table preserves nullable question marks",
			in:   "TABLE users { id i64 PRIMARY KEY, bio str?, emb vec<f32, 3>? };",
			want: "TABLE users { id i64 PRIMARY KEY, bio str?, emb vec<f32, 3>? };",
		},
		{
			name: "comments do not break placeholder counting",
			in:   "/* ? */ /* don't */ SELECT id FROM `notes` WHERE id = ? -- ?\n",
			want: "GET `notes` WHERE id = $p1 -- ? SELECT id",
		},
		{
			name: "composite primary key and join using",
			in:   "CREATE TABLE `memberships` (`org_id` BIGINT NOT NULL, `user_id` BIGINT NOT NULL, `role` VARCHAR(32) NULL, PRIMARY KEY (`org_id`, `user_id`));",
			want: "TABLE `memberships` { `org_id` i64, `user_id` i64, `role` str?, PRIMARY KEY (`org_id`, `user_id`) }",
		},
		{
			name: "select with cross join and join using",
			in:   "SELECT a.id FROM `a` CROSS JOIN `b` JOIN `c` USING (`id`) WHERE a.id = ?",
			want: "GET `a` CROSS JOIN `b` JOIN `c` USING (`id`) WHERE a.id = $p1 SELECT a.id",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := TranslateSQL(tc.in)
			if got != tc.want {
				t.Fatalf("TranslateSQL mismatch:\n in:  %s\n got: %s\n want:%s", tc.in, got, tc.want)
			}
		})
	}
}

func TestParseDSNRedactsCredentialsOnError(t *testing.T) {
	_, _, err := parseDSN("hpql://root:supersecretpassword@127.0.0.1:badport/db")
	if err == nil {
		t.Fatal("expected error for invalid DSN")
	}
	if strings.Contains(err.Error(), "supersecretpassword") {
		t.Fatalf("DSN parse error leaked password: %v", err)
	}
}
