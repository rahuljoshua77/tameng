package store

import (
	"context"
	"database/sql"
	"fmt"
	"sync"
)

// hold keeps the memory allocator of the database from giving a block back to
// the system and asking for it again with every few rows. It returns a block of
// 64 KB as soon as nothing in it is used, and SQLite takes and frees working
// memory of 2 to 16 KB one piece at a time. An empty database in memory, which
// stays open, keeps one piece of each of these sizes: a page is one piece.
//
// Without it everything works, only slower, so nothing here is an error.
var hold = sync.OnceFunc(func() {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		return
	}
	conn, err := db.Conn(context.Background()) // never closed
	if err != nil {
		return
	}
	for _, page := range []int{1024, 2048, 4096, 8192} { // with its header each takes the next larger size
		_, _ = conn.ExecContext(context.Background(), fmt.Sprintf(`ATTACH ':memory:' AS p%[1]d; PRAGMA p%[1]d.page_size=%[1]d; CREATE TABLE p%[1]d.t(x)`, page))
	}
})
