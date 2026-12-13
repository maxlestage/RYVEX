-- The script the shell of SQLite runs when RYVEX_TOOLCHAIN_SRC holds its
-- sources (tests/cc_driver.rs): numbers, text, dates, a table of 20000
-- rows with its indexes, aggregates and windows, JSON, FTS4 and FTS5,
-- R-Tree and Geopoly, recursive queries, the modes of the shell. The
-- builds by RYVEX and by the system's compiler print the same.
.headers on
.mode list
PRAGMA journal_mode=WAL;
SELECT 1+1, 7/2, 7.0/2, -7%3, 9223372036854775807+0, 9223372036854775807+1, -9223372036854775808-1, 1e308*10, -1e308*10, 0.1+0.2, 1/3.0, 2.5e-310;
SELECT printf('%d|%5.2f|%e|%g|%x|%o|%q|%Q|%w|%c|%10s|%-10s|%.3s|%!.20g', 42, 3.14159, 12345.678, 0.0001234, 255, 8, 'it''s', NULL, 'x"y', 65, 'right', 'left', 'abcdef', 0.1);
SELECT printf('%.30f', 1.0/7), printf('%.17g', 2.0/3), printf('%lld', -123456789012345), printf('%,d', 1234567890);
SELECT round(2.5), round(-2.5), round(1234.5678, 2), round(1e20, 3), abs(-9223372036854775807), sign(-3.5), ceil(1.2), floor(-1.2), trunc(2.7);
SELECT sqrt(2), exp(1), ln(10), log10(1000), log(2, 1024), pow(2, 0.5), sin(1), cos(1), tan(1), atan2(1, 2), pi(), degrees(pi()), radians(180), mod(17.5, 4), acos(0.5), asinh(1);
SELECT cast('123abc' as integer), cast('1.5e3' as real), cast(12.99 as integer), cast(x'41424344' as text), cast(-0.0 as text), '10' + 5, '3.5' * 2, 1e15 + 0.3, 123456789.123456789;
SELECT typeof(1), typeof(1.0), typeof('a'), typeof(x'00'), typeof(NULL), length('héllo'), length(x'0102'), unicode('é'), char(72, 105, 8364), hex('ü'), upper('straße'), lower('ÀB');
SELECT substr('hello world', 3, 4), substr('hello', -3), replace('aaaa', 'aa', 'b'), trim('  x  '), ltrim('xxyx', 'x'), instr('banana', 'nan'), 'abc' || 'def', quote('a''b'), quote(x'ff00'), concat('a', NULL, 'b'), concat_ws('-', 1, 2, 3);
SELECT 'abc' LIKE 'A%', 'abc' GLOB 'A*', 'a_c' LIKE 'a\_c' ESCAPE '\', 'x' BETWEEN 'a' AND 'z', NULL IS NULL, 5 IN (1, 5, 9), coalesce(NULL, NULL, 3), nullif(4, 4), iif(1 > 2, 'yes', 'no');
SELECT date('2024-02-28', '+1 day'), date('2023-02-28', '+1 day'), datetime(1700000000, 'unixepoch'), strftime('%Y-%m-%d %H:%M:%f %j %w %W %s', '2024-12-31 23:59:59.123'), julianday('2000-01-01 12:00:00'), date('2024-01-31', '+1 month'), time('12:00', '-90 minutes'), unixepoch('2038-01-19 03:14:08'), timediff('2025-03-01', '2024-01-15');
CREATE TABLE t(id INTEGER PRIMARY KEY, name TEXT, score REAL, grp INT, data BLOB);
WITH RECURSIVE c(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM c WHERE n < 20000)
INSERT INTO t(name, score, grp, data) SELECT 'n' || (n * 7919 % 20011), (n * 37 % 1000) / 7.0, n % 13, zeroblob(n % 5) FROM c;
CREATE INDEX t_grp ON t(grp, score DESC);
CREATE INDEX t_name ON t(name COLLATE NOCASE);
SELECT count(*), sum(score), avg(score), min(score), max(score), total(grp), group_concat(DISTINCT grp) FROM t;
SELECT grp, count(*), round(avg(score), 6), max(name), sum(length(data)) FROM t GROUP BY grp HAVING count(*) > 1000 ORDER BY grp DESC;
SELECT id, name, score, rank() OVER (PARTITION BY grp ORDER BY score DESC, id) AS r, sum(score) OVER (ORDER BY id ROWS BETWEEN 2 PRECEDING AND 2 FOLLOWING) AS w, lag(name, 2, '-') OVER (ORDER BY id), ntile(4) OVER (ORDER BY score, id), percent_rank() OVER (ORDER BY score, id), cume_dist() OVER (ORDER BY grp) FROM t WHERE id % 997 = 0 ORDER BY id;
SELECT median(score), percentile(score, 90), percentile_cont(score, 0.25), percentile_disc(score, 0.75) FROM t;
SELECT a.grp, b.grp, count(*) FROM t a JOIN t b ON a.id = b.id + 1 AND a.grp < b.grp WHERE a.id < 300 GROUP BY 1, 2 ORDER BY 3 DESC, 1, 2 LIMIT 5;
SELECT name FROM t WHERE name LIKE 'n1%' ORDER BY name COLLATE NOCASE DESC LIMIT 5 OFFSET 3;
CREATE TABLE u(k TEXT PRIMARY KEY, v INT, w INT GENERATED ALWAYS AS (v * 2) STORED) STRICT, WITHOUT ROWID;
INSERT INTO u(k, v) VALUES ('a', 1), ('b', 2), ('c', 3);
INSERT INTO u(k, v) VALUES ('a', 10) ON CONFLICT(k) DO UPDATE SET v = v + excluded.v;
SELECT * FROM u ORDER BY k;
CREATE TABLE log(msg);
CREATE TRIGGER tr AFTER UPDATE ON u BEGIN INSERT INTO log VALUES ('upd ' || old.k || ' ' || old.v || '->' || new.v); END;
UPDATE u SET v = v * 3 WHERE k > 'a';
SELECT * FROM log;
CREATE VIEW vv AS SELECT grp, max(score) AS m FROM t GROUP BY grp;
SELECT * FROM vv WHERE m > 140 ORDER BY grp;
SAVEPOINT s1; DELETE FROM t WHERE grp = 3; SELECT count(*) FROM t; ROLLBACK TO s1; RELEASE s1; SELECT count(*) FROM t;
SELECT json('{"a":[1,2,{"b":null}],"c":"xé"}'), json_extract('{"a":{"b":[10,20,30]}}', '$.a.b[#-1]'), json_array_length('[1,2,3,[4]]'), json_set('{"a":1}', '$.b', json('[2]')), json_patch('{"a":1,"b":2}', '{"b":null,"c":3}'), json_valid('{x}'), json_quote(3.5), json_type('[1]', '$[0]');
SELECT key, value, type FROM json_each('{"x":1,"y":[2,3],"z":{"w":true}}');
SELECT fullkey, atom FROM json_tree('[1,[2,[3,4.5e10]]]') WHERE atom IS NOT NULL;
SELECT json_group_array(grp ORDER BY grp) FROM (SELECT DISTINCT grp FROM t WHERE grp < 5);
SELECT jsonb('{"a":1}') = jsonb('{"a":1}'), json(jsonb('[1,"two",3.0,null,true]')), hex(jsonb('{"k":"v"}'));
CREATE VIRTUAL TABLE docs USING fts5(title, body);
INSERT INTO docs VALUES ('Compilers', 'A compiler translates source code into machine code'), ('Linkers', 'The linker combines object files into an executable'), ('Debuggers', 'A debugger reads DWARF to map machine code back to source lines'), ('Make', 'make rebuilds what changed from the rules of the makefile');
SELECT title, snippet(docs, 1, '[', ']', '...', 5), round(bm25(docs), 4) FROM docs WHERE docs MATCH 'machine OR code' ORDER BY bm25(docs), title;
SELECT title FROM docs WHERE docs MATCH 'NEAR(source machine, 5)';
SELECT highlight(docs, 1, '<', '>') FROM docs WHERE docs MATCH 'object*';
CREATE VIRTUAL TABLE f4 USING fts4(content);
INSERT INTO f4 VALUES ('the quick brown fox'), ('jumps over the lazy dog'), ('the dog barks');
SELECT docid, offsets(f4), matchinfo(f4) FROM f4 WHERE f4 MATCH 'the dog';
CREATE VIRTUAL TABLE rt USING rtree(id, minx, maxx, miny, maxy);
WITH RECURSIVE c(n) AS (SELECT 0 UNION ALL SELECT n+1 FROM c WHERE n < 999) INSERT INTO rt SELECT n, n % 100, n % 100 + 5.5, n / 10, n / 10 + 2.25 FROM c;
SELECT count(*), sum(id) FROM rt WHERE minx >= 10 AND maxx <= 40 AND miny >= 20 AND maxy <= 60;
SELECT geopoly_area(geopoly_regular(0, 0, 10, 12)), geopoly_json(geopoly_bbox('[[0,0],[3,0],[3,4],[0,0]]')), geopoly_contains_point('[[0,0],[4,0],[4,4],[0,4],[0,0]]', 2, 2), geopoly_within('[[1,1],[2,1],[2,2],[1,1]]', '[[0,0],[4,0],[4,4],[0,4],[0,0]]');
SELECT value FROM generate_series(1, 50, 7);
WITH RECURSIVE
  xaxis(x) AS (VALUES(-2.0) UNION ALL SELECT x+0.05 FROM xaxis WHERE x<1.2),
  yaxis(y) AS (VALUES(-1.0) UNION ALL SELECT y+0.1 FROM yaxis WHERE y<1.0),
  m(iter, cx, cy, x, y) AS (
    SELECT 0, x, y, 0.0, 0.0 FROM xaxis, yaxis
    UNION ALL
    SELECT iter+1, cx, cy, x*x-y*y + cx, 2.0*x*y + cy FROM m
     WHERE (x*x + y*y) < 4.0 AND iter<28
  ),
  m2(iter, cx, cy) AS (SELECT max(iter), cx, cy FROM m GROUP BY cx, cy),
  a(t) AS (SELECT group_concat( substr(' .+*#', 1+min(iter/7,4), 1), '') FROM m2 GROUP BY cy)
SELECT group_concat(rtrim(t),x'0a') FROM a;
WITH RECURSIVE fib(a, b, n) AS (SELECT 0, 1, 0 UNION ALL SELECT b, a + b, n + 1 FROM fib WHERE n < 90) SELECT n, a FROM fib WHERE n % 10 = 0;
SELECT hex(zeroblob(4)), length(randomblob(100)), hex(unhex('4142')), format('%08.3f', -3.14159);
SELECT sum(x), total(x), avg(x) FROM (SELECT 1e100 AS x UNION ALL SELECT -1e100 UNION ALL SELECT 1.0);
SELECT 1.0 / 0, 0 / 0, 5 % 0, -9223372036854775808 / -1, abs(1e400), -(-9223372036854775807 - 1);
SELECT * FROM t WHERE score IN (SELECT max(score) FROM t GROUP BY grp) AND id < 50 ORDER BY id;
ANALYZE;
SELECT tbl, idx, stat FROM sqlite_stat1 ORDER BY tbl, idx;
EXPLAIN QUERY PLAN SELECT * FROM t WHERE grp = 5 AND score > 10 ORDER BY score DESC;
SELECT count(*) FROM pragma_table_info('t');
PRAGMA integrity_check;
PRAGMA foreign_key_check;
CREATE TABLE parent(id INTEGER PRIMARY KEY); CREATE TABLE child(pid REFERENCES parent(id) ON DELETE CASCADE);
PRAGMA foreign_keys = ON;
INSERT INTO parent VALUES (1), (2); INSERT INTO child VALUES (1), (1), (2);
DELETE FROM parent WHERE id = 1; SELECT count(*) FROM child;
SELECT name, sql FROM sqlite_schema WHERE type = 'table' ORDER BY name LIMIT 6;
.mode csv
SELECT id, name, score FROM t WHERE id IN (1, 2, 3, 19999, 20000);
.mode json
SELECT k, v, w FROM u;
.mode box
SELECT grp, count(*) AS n FROM t WHERE grp < 4 GROUP BY grp;
.mode list
VACUUM;
PRAGMA page_count;
.dump u
