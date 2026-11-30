package main

import (
	"io"
	"net/http"
)

// A backend that answers like the bingo API: small JSON, no logging.
func main() {
	http.ListenAndServe("127.0.0.1:18081", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"ok":true,"round":3,"called":[12,45,7,33,61],"marked":[3,12,17]}`)
	}))
}
