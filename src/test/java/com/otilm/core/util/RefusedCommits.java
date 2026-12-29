package com.otilm.core.util;

import org.springframework.jdbc.core.JdbcTemplate;

/**
 * Makes the database refuse to commit a transaction that wrote a matching row, so all of its work succeeds and only the
 * commit fails. Remove it in {@code @AfterEach}: the trigger outlives the test's own data.
 */
public final class RefusedCommits {

    private static final String TRIGGER = "refuse_commit";

    private RefusedCommits() {
    }

    /** @param condition SQL over the written row, such as {@code NEW.name = 'poisoned'} */
    public static void install(JdbcTemplate jdbc, String table, String condition) {
        jdbc.execute("""
                CREATE OR REPLACE FUNCTION refuse_commit() RETURNS TRIGGER AS $$
                BEGIN
                    RAISE EXCEPTION 'commit refused by the test';
                END
                $$ LANGUAGE plpgsql""");
        jdbc.execute("""
                CREATE CONSTRAINT TRIGGER %s AFTER INSERT OR UPDATE ON %s DEFERRABLE INITIALLY DEFERRED
                FOR EACH ROW WHEN (%s) EXECUTE FUNCTION refuse_commit()""".formatted(TRIGGER, table, condition));
    }

    public static void remove(JdbcTemplate jdbc, String table) {
        jdbc.execute("DROP TRIGGER IF EXISTS %s ON %s".formatted(TRIGGER, table));
        jdbc.execute("DROP FUNCTION IF EXISTS refuse_commit()");
    }
}
