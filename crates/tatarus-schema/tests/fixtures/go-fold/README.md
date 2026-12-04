# Go's simple case folding, as an oracle for `fold_key`

`orbits.txt` lists every Unicode simple-fold orbit that has more than one
member, as the Go standard library knows it (`unicode.SimpleFold`). Go's
`encoding/json` binds a member name to a struct field with `bytes.EqualFold`,
which treats the members of one orbit as the same letter: `K`, `k` and the
Kelvin sign U+212A are one orbit, and `S`, `s` and the long s U+017F are
another.

The unit test `fold_key_joins_every_orbit_that_go_folds_together` in
`src/text.rs` reads this file and checks that `fold_key` gives one key to the
members of every orbit. The test needs no Go toolchain. Regenerate the file
when Go's Unicode tables change, and keep the header of `orbits.txt` accurate:

```bash
go run orbits.go > orbits.body
```

with this program saved as `orbits.go` (it needs only the standard library):

```go
package main

import (
	"bufio"
	"fmt"
	"os"
	"unicode"
)

func main() {
	w := bufio.NewWriter(os.Stdout)
	defer w.Flush()
	seen := map[rune]bool{}
	for r := rune(0); r <= unicode.MaxRune; r++ {
		if seen[r] || (r >= 0xD800 && r <= 0xDFFF) {
			continue
		}
		orbit := []rune{r}
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			orbit = append(orbit, f)
		}
		for _, o := range orbit {
			seen[o] = true
		}
		if len(orbit) > 1 {
			for i, o := range orbit {
				if i > 0 {
					fmt.Fprint(w, " ")
				}
				fmt.Fprintf(w, "%X", o)
			}
			fmt.Fprintln(w)
		}
	}
}
```
