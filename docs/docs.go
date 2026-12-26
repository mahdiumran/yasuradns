// Package docs embeds the panel user guide; server administration stays in runbook.md.
package docs

import _ "embed"

//go:embed panduan.md
var Guide string
