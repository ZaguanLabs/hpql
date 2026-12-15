package hpqlsql

import "testing"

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
