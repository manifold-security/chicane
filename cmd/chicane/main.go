package main

import "github.com/manifold-security/chicane/guardapp"

var (
	version = "dev"
	commit  = "unknown"
)

func main() {
	guardapp.Execute(guardapp.Options{
		BinaryName: "chicane",
		Version:    version,
		Commit:     commit,
	})
}
