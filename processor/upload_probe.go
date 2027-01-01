package processor

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/xml"
	"io"
	"log/slog"
	"mime"
	"mime/multipart"
	"slices"
	"strings"

	"golang.org/x/net/html"
)

const (
	maxMultipartInspectParts     = 16
	maxMultipartMagicPeekBytes   = 4096
	maxMultipartFilenameLogLen   = 96
	maxStructuredBase64PeekChars = 5464
)

var (
	// executableUploadExtensions matches server-side script, IIS handler, config, and executable
	// extensions case-insensitively to catch upload-filter case-bypass probes (e.g. x.ASHX, a.aspX).
	executableUploadExtensions = map[string]struct{}{
		"ashx": {}, "aspx": {}, "asmx": {}, "asp": {}, "asax": {}, "ascx": {},
		"svc": {}, "cshtml": {}, "soap": {},
		"php": {}, "phtml": {}, "pht": {}, "phtm": {}, "php3": {}, "php4": {}, "php5": {}, "php7": {}, "php8": {}, "phps": {}, "phar": {},
		"jsp": {}, "jspx": {}, "shtml": {}, "cgi": {}, "pl": {}, "py": {}, "rb": {},
		"sh": {}, "bash": {}, "zsh": {}, "bat": {}, "cmd": {},
		"ps1": {}, "exe": {}, "dll": {}, "com": {}, "msi": {}, "vbs": {}, "hta": {},
		"war": {}, "jar": {},
		"config": {}, "htaccess": {},
	}

	// doubleExtScriptExtensions matches unmistakable server-side script extensions embedded before
	// a benign document extension (e.g. shell.php.pdf, handler.aspx.png), excluding extensions
	// such as .com/.pl/.sh/.py/.rb that can legitimately appear in middle labels (e.g. example.com.pdf).
	doubleExtScriptExtensions = map[string]struct{}{
		"ashx": {}, "aspx": {}, "asmx": {}, "asp": {},
		"php": {}, "phtml": {}, "pht": {}, "phtm": {}, "php3": {}, "php4": {}, "php5": {}, "php7": {}, "php8": {}, "phps": {}, "phar": {},
		"jsp": {}, "jspx": {}, "shtml": {},
	}

	// benignDocumentExtensions lists upload extensions where an executable or server-script magic
	// header (MZ, ELF, Mach-O, <?php, <%@, #!) indicates a disguised tool/webshell payload.
	benignDocumentExtensions = map[string]struct{}{
		"jpg": {}, "jpeg": {}, "png": {}, "gif": {}, "webp": {}, "bmp": {},
		"pdf": {}, "txt": {}, "csv": {}, "doc": {}, "docx": {}, "xls": {}, "xlsx": {},
	}

	webshellOSProbeRaw    = []byte("OSPROBE_")
	webshellOSProbePctUpp = []byte("OSPROBE%5F")
	webshellOSProbePctLow = []byte("OSPROBE%5f")

	// webshellOSProbeInvokePrefixes matches explicit shell output commands immediately preceding
	// an OSPROBE_<token> marker (e.g. "echo OSPROBE_4821", "printf OSPROBE_9f2a").
	webshellOSProbeInvokePrefixes = [...]string{
		"echo ", "echo\t", "echo+", "echo%20",
		"printf ", "printf\t", "printf+", "printf%20",
	}
)

type osProbeBodyInfo struct {
	matched     bool
	observeOnly bool
}

func isASCIIAlnum(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

// findOSProbeTokenIndex locates the first case-sensitive "OSPROBE_" (or percent-encoded
// underscore) followed by at least two alphanumeric token characters, returning its start index.
func findOSProbeTokenIndex(s string) int {
	best := -1
	for _, needle := range [...]string{"OSPROBE_", "OSPROBE%5F", "OSPROBE%5f"} {
		off := 0
		for off < len(s) {
			idx := strings.Index(s[off:], needle)
			if idx < 0 {
				break
			}
			pos := off + idx
			after := pos + len(needle)
			if after+1 < len(s) && isASCIIAlnum(s[after]) && isASCIIAlnum(s[after+1]) {
				if best < 0 || pos < best {
					best = pos
				}
				break
			}
			off = after
		}
	}
	return best
}

// hasOSProbeTokenString reports whether s contains the case-sensitive marker "OSPROBE_"
// (or percent-encoded underscore) followed by at least two alphanumeric token characters.
func hasOSProbeTokenString(s string) bool {
	return findOSProbeTokenIndex(s) >= 0
}

// isValidOSProbeInvokeBetween reports whether the substring between an echo/printf command
// and OSPROBE_<token> contains only short shell argument syntax (whitespace, '+', '%20',
// quotes, format specifier '%s', or short echo flags like -n/-e/-E), rejecting prose text
// such as "the echo chamber mentions OSPROBE_AB".
func isValidOSProbeInvokeBetween(between string) bool {
	if between == "" {
		return true
	}
	// Normalize URL-encoded spaces and '+' form separators before tokenizing.
	norm := strings.ReplaceAll(between, "%20", " ")
	norm = strings.ReplaceAll(norm, "+", " ")
	norm = strings.ReplaceAll(norm, "\t", " ")
	for tok := range strings.FieldsSeq(norm) {
		trimmed := strings.Trim(tok, `'"`)
		if trimmed == "" || trimmed == "%s" || trimmed == "--" {
			continue
		}
		if len(trimmed) >= 2 && len(trimmed) <= 4 && trimmed[0] == '-' {
			validFlag := true
			for i := 1; i < len(trimmed); i++ {
				switch trimmed[i] {
				case 'n', 'e', 'E':
				default:
					validFlag = false
				}
			}
			if validFlag {
				continue
			}
		}
		return false
	}
	return true
}

// hasOSProbeShellInvocation reports whether s contains any OSPROBE_<token> marker directly
// preceded (within a short bounded shell argument window) by an explicit shell echo/printf
// invocation (e.g. `echo OSPROBE_4821`, `echo -n 'OSPROBE_4821'`, `id; echo OSPROBE_9f2a`).
func hasOSProbeShellInvocation(s string) bool {
	for _, needle := range [...]string{"OSPROBE_", "OSPROBE%5F", "OSPROBE%5f"} {
		off := 0
		for off < len(s) {
			idx := strings.Index(s[off:], needle)
			if idx < 0 {
				break
			}
			pos := off + idx
			after := pos + len(needle)
			off = after
			if pos == 0 || after+1 >= len(s) || !isASCIIAlnum(s[after]) || !isASCIIAlnum(s[after+1]) {
				continue
			}
			lookbackStart := max(0, pos-32)
			prefix := strings.ToLower(s[lookbackStart:pos])
			for _, inv := range webshellOSProbeInvokePrefixes {
				invIdx := strings.LastIndex(prefix, inv)
				if invIdx < 0 {
					continue
				}
				if invIdx > 0 && isASCIIAlnum(prefix[invIdx-1]) {
					continue
				}
				between := prefix[invIdx+len(inv):]
				if isValidOSProbeInvokeBetween(between) {
					return true
				}
			}
		}
	}
	return false
}

func isMultipartContentType(contentType string) bool {
	mediaType, _, err := mime.ParseMediaType(contentType)
	return err == nil && strings.EqualFold(mediaType, "multipart/form-data")
}

func isStructuredCommandContentType(contentType string) bool {
	mediaType, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		return false
	}
	low := strings.ToLower(mediaType)
	return low == "application/json" ||
		strings.HasSuffix(low, "+json") ||
		low == "application/x-www-form-urlencoded"
}

// hasWebshellOSProbeBody reports whether rawBody contains the case-sensitive OSPROBE_
// command-execution verification token (raw or percent-encoded underscore) within
// maxInspectBodyBytes.
func hasWebshellOSProbeBody(rawBody []byte) bool {
	if len(rawBody) == 0 {
		return false
	}
	window := rawBody
	if len(window) > maxInspectBodyBytes {
		window = window[:maxInspectBodyBytes]
	}
	if !bytes.Contains(window, webshellOSProbeRaw) &&
		!bytes.Contains(window, webshellOSProbePctUpp) &&
		!bytes.Contains(window, webshellOSProbePctLow) {
		return false
	}
	return hasOSProbeTokenString(string(window))
}

// inspectWebshellOSProbeBody checks structured non-multipart request bodies (parsed JSON and
// application/x-www-form-urlencoded) for case-sensitive OSPROBE_<token> command-verification
// markers. Enforcement requires explicit shell output invocation syntax (echo/printf) directly
// tied to the marker inside a structured text field; bare markers in generic fields and any
// unrecognized/unparsed raw bodies remain observe-only telemetry, and multipart file
// attachments are excluded.
func inspectWebshellOSProbeBody(contentType string, bodyMap map[string]any, bodyParsed bool, rawBody []byte) osProbeBodyInfo {
	if len(rawBody) == 0 || isMultipartContentType(contentType) {
		return osProbeBodyInfo{}
	}
	if bodyParsed && len(bodyMap) > 0 && isStructuredCommandContentType(contentType) {
		type frame struct {
			key   string
			val   any
			depth int
		}
		keys := make([]string, 0, len(bodyMap))
		for k := range bodyMap {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		queue := make([]frame, 0, len(keys))
		for _, k := range keys {
			queue = append(queue, frame{key: k, val: bodyMap[k], depth: 0})
		}
		observed := false
		for head := 0; head < len(queue) && head < 64; head++ {
			cur := queue[head]
			switch typed := cur.val.(type) {
			case string:
				if len(typed) > maxWebAttackScanBytes {
					typed = typed[:maxWebAttackScanBytes]
				}
				if hasOSProbeTokenString(typed) {
					if hasOSProbeShellInvocation(typed) {
						return osProbeBodyInfo{matched: true, observeOnly: false}
					}
					observed = true
				}
			case []string:
				if cur.depth < 6 {
					for _, item := range typed {
						if len(queue) >= 64 {
							break
						}
						queue = append(queue, frame{key: cur.key, val: item, depth: cur.depth + 1})
					}
				}
			case []any:
				if cur.depth < 6 {
					for _, item := range typed {
						if len(queue) >= 64 {
							break
						}
						queue = append(queue, frame{key: cur.key, val: item, depth: cur.depth + 1})
					}
				}
			case map[string]any:
				if cur.depth < 6 {
					subKeys := make([]string, 0, len(typed))
					for k := range typed {
						subKeys = append(subKeys, k)
					}
					slices.Sort(subKeys)
					for _, k := range subKeys {
						if len(queue) >= 64 {
							break
						}
						queue = append(queue, frame{key: k, val: typed[k], depth: cur.depth + 1})
					}
				}
			}
		}
		if observed {
			return osProbeBodyInfo{matched: true, observeOnly: true}
		}
		return osProbeBodyInfo{}
	}
	if !hasWebshellOSProbeBody(rawBody) {
		return osProbeBodyInfo{}
	}
	return osProbeBodyInfo{
		matched:     true,
		observeOnly: true,
	}
}

type multipartUploadInfo struct {
	filenames   []string
	suspicious  bool
	observeOnly bool
	reason      string
}

func checkUploadFilenameBase(base string) (reason string, suspicious bool) {
	if base == "" {
		return "", false
	}
	if base == "web.config" || base == ".htaccess" {
		return "executable_extension", true
	}
	if dot := strings.LastIndexByte(base, '.'); dot >= 0 && dot+1 < len(base) {
		ext := base[dot+1:]
		if _, bad := executableUploadExtensions[ext]; bad {
			return "executable_extension", true
		}
		if _, isDoc := benignDocumentExtensions[ext]; isDoc {
			stem := base[:dot]
			for stem != "" {
				prevDot := strings.LastIndexByte(stem, '.')
				if prevDot < 0 {
					break
				}
				mid := stem[prevDot+1:]
				if _, badMid := doubleExtScriptExtensions[mid]; badMid {
					return "double_executable_extension", true
				}
				stem = stem[:prevDot]
			}
		}
	}
	return "", false
}

func isSuspiciousUploadFilename(rawName string) (reason string, suspicious bool) {
	if rawName == "" {
		return "", false
	}
	low := strings.ToLower(rawName)
	if rawName == ".." ||
		strings.ContainsAny(rawName, `/\`) ||
		strings.ContainsRune(rawName, '\x00') ||
		strings.Contains(low, "%00") ||
		strings.Contains(low, "%2f") ||
		strings.Contains(low, "%5c") ||
		strings.HasSuffix(rawName, ";") ||
		strings.HasSuffix(rawName, " ") ||
		strings.HasSuffix(rawName, "\t") {
		return "filename_traversal_or_parser_trick", true
	}
	base := strings.TrimSpace(low)
	// Catch IIS/Apache embedded semicolon parameter tricks (e.g. shell.php;1.jpg, handler.asp;.png)
	// without flagging benign filenames such as notes;2026.txt.
	if before, _, hasSemi := strings.Cut(base, ";"); hasSemi {
		cleanedBefore := strings.TrimRight(strings.TrimSpace(before), ".")
		if _, bad := checkUploadFilenameBase(cleanedBefore); bad {
			return "filename_traversal_or_parser_trick", true
		}
	}
	// Catch trailing-dot parser tricks on executable filenames (e.g. shell.php., web.config..).
	if strings.HasSuffix(base, ".") {
		trimmedDots := strings.TrimRight(base, ".")
		if _, bad := checkUploadFilenameBase(trimmedDots); bad {
			return "filename_traversal_or_parser_trick", true
		}
	}
	return checkUploadFilenameBase(base)
}

type uploadMarkupKind uint8

const (
	uploadMarkupNone uploadMarkupKind = iota
	uploadMarkupHTML
	uploadMarkupXML
)

func shouldInspectUploadMagic(rawName string) (inspectMagic bool, markup uploadMarkupKind) {
	low := strings.ToLower(strings.TrimSpace(rawName))
	if low == "" {
		return false, uploadMarkupNone
	}
	dot := strings.LastIndexByte(low, '.')
	if dot < 0 || dot+1 >= len(low) {
		// Extensionless uploads (e.g. f_txt, payload) and trailing-dot filenames still undergo
		// executable/polyglot script magic inspection.
		return true, uploadMarkupNone
	}
	ext := low[dot+1:]
	if _, isDoc := benignDocumentExtensions[ext]; isDoc {
		return true, uploadMarkupNone
	}
	switch ext {
	case "svg", "xml":
		return true, uploadMarkupXML
	case "html", "htm":
		return true, uploadMarkupHTML
	}
	return false, uploadMarkupNone
}

func markupKindForContentType(contentType string) uploadMarkupKind {
	if strings.TrimSpace(contentType) == "" {
		return uploadMarkupNone
	}
	mediaType, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		mediaType, _, _ = strings.Cut(contentType, ";")
		mediaType = strings.TrimSpace(mediaType)
	}
	switch strings.ToLower(mediaType) {
	case "image/svg+xml", "application/xml", "text/xml", "application/xhtml+xml":
		return uploadMarkupXML
	case "text/html":
		return uploadMarkupHTML
	default:
		return uploadMarkupNone
	}
}

func hasPolyglotBinaryHeader(head []byte) bool {
	if len(head) >= 6 && (bytes.HasPrefix(head, []byte("GIF87a")) || bytes.HasPrefix(head, []byte("GIF89a"))) {
		return true
	}
	if len(head) >= 8 && bytes.Equal(head[:8], []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}) {
		return true
	}
	if len(head) >= 3 && head[0] == 0xff && head[1] == 0xd8 && head[2] == 0xff {
		return true
	}
	if len(head) >= 5 && bytes.HasPrefix(head, []byte("%PDF-")) {
		return true
	}
	if len(head) >= 12 && bytes.HasPrefix(head, []byte("RIFF")) && bytes.Equal(head[8:12], []byte("WEBP")) {
		return true
	}
	if len(head) >= 4 && bytes.Equal(head[:4], []byte{'P', 'K', 0x03, 0x04}) {
		return true
	}
	return false
}

// hasEmbeddedServerScriptMarker detects server-side script tags embedded after a recognized
// binary/document magic header (polyglot uploads such as `GIF89a; <?php ...` or
// `%PDF-1.4\n<%@ Page ... %>`). Requiring a recognized polyglot binary/document header avoids
// false positives on plain-text tutorials/docs containing PHP or ASP code snippets (leading
// offset-0 script markers on plain text remain caught by hasExecutableOrScriptMagic).
func hasEmbeddedServerScriptMarker(head []byte) bool {
	if len(head) < 8 || !hasPolyglotBinaryHeader(head) {
		return false
	}
	low := bytes.ToLower(head)
	// Polyglot PHP tag (`<?php` followed by whitespace, `/`, or `(`).
	off := 0
	for off < len(low) {
		idx := bytes.Index(low[off:], []byte("<?php"))
		if idx < 0 {
			break
		}
		after := off + idx + 5
		if after < len(low) {
			c := low[after]
			if c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '/' || c == '(' {
				return true
			}
		}
		off = after
	}
	// Polyglot PHP short-echo tag (`<?= ... ?>`) requiring a closing tag in the inspected window.
	if _, after, ok := bytes.Cut(head, []byte("<?=")); ok {
		if bytes.Contains(after, []byte("?>")) {
			return true
		}
	}
	// Polyglot ASP/JSP directive (`<%@ ... %>`) requiring a closing tag in the inspected window.
	if _, after, ok := bytes.Cut(head, []byte("<%@")); ok {
		if bytes.Contains(after, []byte("%>")) {
			return true
		}
	}
	return false
}

func isExecutableScriptTypeAttr(rawType string) bool {
	mt := strings.TrimSpace(rawType)
	if mt == "" {
		return true
	}
	if parsed, _, err := mime.ParseMediaType(mt); err == nil {
		mt = parsed
	} else {
		mt, _, _ = strings.Cut(mt, ";")
		mt = strings.TrimSpace(mt)
	}
	switch strings.ToLower(mt) {
	case "module",
		"text/javascript", "application/javascript",
		"text/ecmascript", "application/ecmascript",
		"text/jscript", "text/livescript",
		"text/javascript1.0", "text/javascript1.1", "text/javascript1.2",
		"text/javascript1.3", "text/javascript1.4", "text/javascript1.5",
		"text/x-javascript", "application/x-javascript",
		"text/x-ecmascript", "application/x-ecmascript":
		return true
	default:
		// Inert data blocks (application/ld+json, application/json, importmap, text/template, etc.)
		return false
	}
}

// hasExecutableMarkupScriptTag inspects bounded HTML or XML/SVG prefixes for executable <script>
// start elements while ignoring comments, XML CDATA sections, and inert HTML data blocks
// (such as <script type="application/ld+json">).
func hasExecutableMarkupScriptTag(head []byte, kind uploadMarkupKind) bool {
	if len(head) < 8 || kind == uploadMarkupNone {
		return false
	}
	if kind == uploadMarkupXML {
		dec := xml.NewDecoder(bytes.NewReader(head))
		dec.Strict = false
		for {
			tok, err := dec.Token()
			if err != nil {
				return false
			}
			if se, ok := tok.(xml.StartElement); ok && strings.EqualFold(se.Name.Local, "script") {
				scriptType := ""
				for _, attr := range se.Attr {
					if strings.EqualFold(attr.Name.Local, "type") {
						scriptType = attr.Value
						break
					}
				}
				if isExecutableScriptTypeAttr(scriptType) {
					return true
				}
			}
		}
	}
	tok := html.NewTokenizer(bytes.NewReader(head))
	for {
		tt := tok.Next()
		switch tt {
		case html.ErrorToken:
			return false
		case html.StartTagToken, html.SelfClosingTagToken:
			name, hasAttr := tok.TagName()
			if !bytes.EqualFold(name, []byte("script")) {
				continue
			}
			scriptType := ""
			for hasAttr {
				var k, v []byte
				k, v, hasAttr = tok.TagAttr()
				if bytes.EqualFold(k, []byte("type")) {
					scriptType = string(v)
				}
			}
			if isExecutableScriptTypeAttr(scriptType) {
				return true
			}
		}
	}
}

func hasExecutableOrScriptMagic(head []byte) bool {
	if len(head) < 2 {
		return false
	}
	// Windows PE ("MZ" + valid DOS header e_lfanew pointing to "PE\x00\x00"),
	// Linux ELF ("\x7fELF"), Mach-O (32/64 big/little endian + fat binary).
	if head[0] == 'M' && head[1] == 'Z' && len(head) >= 64 {
		peOff := int(binary.LittleEndian.Uint32(head[60:64]))
		if peOff >= 64 && peOff+4 <= len(head) {
			if bytes.Equal(head[peOff:peOff+4], []byte{'P', 'E', 0, 0}) {
				return true
			}
		} else if peOff >= 64 && peOff%4 == 0 && peOff <= 4096 && bytes.IndexByte(head[2:60], 0) >= 0 {
			return true
		}
	}
	if len(head) >= 4 {
		if bytes.Equal(head[:4], []byte{0x7f, 'E', 'L', 'F'}) ||
			bytes.Equal(head[:4], []byte{0xfe, 0xed, 0xfa, 0xce}) ||
			bytes.Equal(head[:4], []byte{0xfe, 0xed, 0xfa, 0xcf}) ||
			bytes.Equal(head[:4], []byte{0xce, 0xfa, 0xed, 0xfe}) ||
			bytes.Equal(head[:4], []byte{0xcf, 0xfa, 0xed, 0xfe}) ||
			bytes.Equal(head[:4], []byte{0xca, 0xfe, 0xba, 0xbe}) {
			return true
		}
	}
	trimmed := bytes.TrimSpace(head)
	if len(trimmed) < 2 {
		return false
	}
	if bytes.HasPrefix(trimmed, []byte("#!")) || bytes.HasPrefix(trimmed, []byte("<%@")) || bytes.HasPrefix(trimmed, []byte("<?=")) {
		return true
	}
	low := bytes.ToLower(trimmed)
	if bytes.HasPrefix(low, []byte("<?php")) {
		return true
	}
	return hasEmbeddedServerScriptMarker(head)
}

// isStructuredUploadContentType aligns with parseInspectableBody's lenient media-type extraction
// (stripping parameters after ';' when mime.ParseMediaType fails) while explicitly excluding
// non-structured media types such as text/plain.
func isStructuredUploadContentType(contentType string, bodyFormat BodyFormat) bool {
	ct := strings.TrimSpace(contentType)
	if ct == "" {
		return bodyFormat == BodyFormatJSON
	}
	mediaType := ""
	if mt, _, err := mime.ParseMediaType(ct); err == nil {
		mediaType = mt
	} else {
		mediaType, _, _ = strings.Cut(ct, ";")
		mediaType = strings.TrimSpace(mediaType)
	}
	low := strings.ToLower(mediaType)
	return low == "application/json" ||
		strings.HasSuffix(low, "+json") ||
		low == "application/x-www-form-urlencoded"
}

func appendStructuredStringValues(dst []string, raw any) []string {
	switch typed := raw.(type) {
	case string:
		if typed != "" {
			dst = append(dst, typed)
		}
	case []string:
		for _, item := range typed {
			if item != "" {
				dst = append(dst, item)
			}
		}
	}
	return dst
}

func hasStructuredUploadPayloadField(bodyMap map[string]any) bool {
	for _, key := range [...]string{"content", "data", "content_b64", "content_base64"} {
		if v, ok := bodyMap[key]; ok && v != nil {
			return true
		}
	}
	return false
}

// inspectStructuredUpload inspects parsed JSON or form-urlencoded upload payloads carrying a
// top-level `filename`/`file_name` field (including repeated form values) and optional
// `content`/`data`/`content_b64`/`content_base64` payload with the same filename and leading
// magic-byte checks applied to multipart uploads. Filename-only metadata payloads without any
// sibling content/data field remain observe-only so editor rename/metadata APIs are never disrupted.
func inspectStructuredUpload(bodyMap map[string]any) multipartUploadInfo {
	if len(bodyMap) == 0 {
		return multipartUploadInfo{}
	}
	var rawFilenames []string
	for _, key := range [...]string{"filename", "file_name"} {
		rawFilenames = appendStructuredStringValues(rawFilenames, bodyMap[key])
	}
	if len(rawFilenames) == 0 {
		return multipartUploadInfo{}
	}
	hasPayload := hasStructuredUploadPayloadField(bodyMap)
	var out multipartUploadInfo
	inspectMagic := false
	uniformMarkup := uploadMarkupNone
	markupUniform := len(rawFilenames) > 0
	for i, rawFilename := range rawFilenames {
		if len(out.filenames) < maxMultipartInspectParts {
			out.filenames = append(out.filenames, sanitizeLogValue(rawFilename, maxMultipartFilenameLogLen))
		}
		if !out.suspicious {
			if reason, bad := isSuspiciousUploadFilename(rawFilename); bad {
				out.suspicious = true
				out.observeOnly = !hasPayload
				out.reason = reason
			}
		}
		m, mk := shouldInspectUploadMagic(rawFilename)
		if m {
			inspectMagic = true
		}
		if mk == uploadMarkupNone {
			markupUniform = false
		} else if i == 0 {
			uniformMarkup = mk
		} else if mk != uniformMarkup {
			markupUniform = false
		}
	}
	// Only apply HTML/XML <script> inspection to structured body content when every filename in
	// the request maps to the same markup kind (avoiding ambiguous association across mixed
	// repeated form fields such as icon.svg + notes.txt).
	markupKind := uploadMarkupNone
	if markupUniform {
		markupKind = uniformMarkup
	}
	if out.suspicious || !inspectMagic || !hasPayload {
		return out
	}
	var rawContents []string
	for _, key := range [...]string{"content", "data"} {
		rawContents = appendStructuredStringValues(rawContents, bodyMap[key])
	}
	for _, v := range rawContents {
		head := v
		if len(head) > maxMultipartMagicPeekBytes {
			head = head[:maxMultipartMagicPeekBytes]
		}
		headBytes := []byte(head)
		if hasExecutableOrScriptMagic(headBytes) || hasExecutableMarkupScriptTag(headBytes, markupKind) {
			out.suspicious = true
			out.reason = "magic_mismatch"
			return out
		}
	}
	var b64Contents []string
	for _, key := range [...]string{"content_b64", "content_base64"} {
		b64Contents = appendStructuredStringValues(b64Contents, bodyMap[key])
	}
	for _, v := range b64Contents {
		if decoded := decodeLeadingBase64(v); len(decoded) > 0 &&
			(hasExecutableOrScriptMagic(decoded) || hasExecutableMarkupScriptTag(decoded, markupKind)) {
			out.suspicious = true
			out.reason = "magic_mismatch"
			return out
		}
	}
	return out
}

func decodeLeadingBase64(raw string) []byte {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	// Strip ASCII whitespace inside the bounded leading window so wrapped base64 decodes cleanly.
	var compact [maxStructuredBase64PeekChars]byte
	n := 0
	for i := 0; i < len(trimmed) && n < len(compact); i++ {
		c := trimmed[i]
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			continue
		}
		compact[n] = c
		n++
	}
	if n < 3 {
		return nil
	}
	// When we truncated mid-stream, align to a 4-char quantum so StdEncoding decodes the prefix.
	prefix := compact[:n]
	if n == len(compact) && len(trimmed) > n {
		prefix = prefix[:(n/4)*4]
	}
	if decoded, err := base64.StdEncoding.DecodeString(string(prefix)); err == nil {
		return decoded
	}
	if decoded, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(string(prefix), "=")); err == nil {
		return decoded
	}
	return nil
}

// inspectMultipartUpload inspects bounded multipart/form-data part filenames and leading magic
// bytes without allocating or buffering entire uploads beyond raw.
func inspectMultipartUpload(contentType string, raw []byte) multipartUploadInfo {
	if len(raw) == 0 || strings.TrimSpace(contentType) == "" {
		return multipartUploadInfo{}
	}
	mediaType, params, err := mime.ParseMediaType(contentType)
	if err != nil || !strings.EqualFold(mediaType, "multipart/form-data") {
		return multipartUploadInfo{}
	}
	boundary := params["boundary"]
	if boundary == "" {
		return multipartUploadInfo{}
	}

	mr := multipart.NewReader(bytes.NewReader(raw), boundary)
	var out multipartUploadInfo
	var headBuf [maxMultipartMagicPeekBytes]byte

	for {
		part, err := mr.NextPart()
		if err != nil {
			break
		}
		// Extract the raw filename parameter from Content-Disposition before multipart's
		// FileName() strips directory components, so path-traversal probes (../probe.txt) are caught.
		rawFilename := ""
		if _, cdParams, cdErr := mime.ParseMediaType(part.Header.Get("Content-Disposition")); cdErr == nil {
			rawFilename = cdParams["filename"]
		}
		if rawFilename == "" {
			rawFilename = part.FileName()
		}
		if rawFilename == "" {
			_ = part.Close()
			continue
		}
		if len(out.filenames) < maxMultipartInspectParts {
			out.filenames = append(out.filenames, sanitizeLogValue(rawFilename, maxMultipartFilenameLogLen))
		}

		if !out.suspicious {
			if reason, bad := isSuspiciousUploadFilename(rawFilename); bad {
				out.suspicious = true
				out.reason = reason
			}
		}
		if !out.suspicious {
			inspectMagic, markupKind := shouldInspectUploadMagic(rawFilename)
			if ctMarkup := markupKindForContentType(part.Header.Get("Content-Type")); ctMarkup != uploadMarkupNone {
				inspectMagic = true
				if markupKind == uploadMarkupNone {
					markupKind = ctMarkup
				}
			}
			if inspectMagic {
				n, _ := io.ReadFull(part, headBuf[:])
				if n > 0 && (hasExecutableOrScriptMagic(headBuf[:n]) || hasExecutableMarkupScriptTag(headBuf[:n], markupKind)) {
					out.suspicious = true
					out.reason = "magic_mismatch"
				}
			}
		}
		_ = part.Close()
	}
	return out
}

// UploadProbeStage detects suspicious multipart file uploads (case-bypass executable/IIS handler
// extensions like .ASHX, path-traversal/null-byte filenames, and PE/ELF/script magic bytes
// disguised as images/documents) and webshell OSPROBE_ command-verification bodies on
// body-inspected routes.
type UploadProbeStage struct{ srv *Server }

func (s *UploadProbeStage) Name() string { return "upload_probe" }

func (s *UploadProbeStage) OnRequestBody(rc *RequestContext) Decision {
	return s.evaluate(rc, true)
}

// recordTrackedBody records telemetry and taints the session/IP for subsequent requests on
// non-protected STREAMED tracked_actions without attempting an immediate block/shadow response
// after earlier body chunks have already been forwarded to origin.
func (s *UploadProbeStage) recordTrackedBody(rc *RequestContext) {
	_ = s.evaluate(rc, false)
}

func (s *UploadProbeStage) evaluate(rc *RequestContext, allowImmediate bool) Decision {
	if s == nil || s.srv == nil || rc == nil || !rc.UploadSuspicious {
		return Decision{Kind: DecisionContinue}
	}
	if rc.KYAVerified || rc.ScannerAllowlisted || rc.BypassFurther {
		return Decision{Kind: DecisionContinue}
	}
	reason := rc.UploadReason
	if reason == "" {
		reason = "suspicious_upload"
	}

	s.srv.incUploadProbe()
	crossOrigin := isCrossOriginRequest(rc)
	ambiguousBrowser := !crossOrigin && isMetadataAmbiguousBrowserGET(rc)
	enforce := !rc.UploadObserveOnly && !crossOrigin && !ambiguousBrowser && rc.Mode != ModeObserve

	if !rc.UploadObserveOnly {
		ipReason := "upload_probe:" + reason
		if !enforce {
			ipReason = "upload_probe_observed:" + reason
		}
		s.srv.publishCanaryIPTaint(rc, ipReason)
	}

	if enforce && rc.Mode.keepsFromOrigin() && rc.SessionCookieBound && rc.Telemetry != nil {
		sh := rc.Shard
		if sh == nil {
			sh = s.srv.shardFor(rc.SessionHash)
		}
		if sh != nil {
			sh.mu.Lock()
			rc.Telemetry.ReconConfirmed = true
			rc.ReconConfirmed = true
			sh.mu.Unlock()
		}
		s.srv.markShadowed(rc.SessionHash)
	}

	s.srv.logTelemetry(
		rc,
		"upload_probe_detected",
		slog.String("defense.upload_reason", reason),
		slog.Int("defense.upload_file_count", len(rc.UploadFilenames)),
		slog.Bool("defense.upload_observe_only", rc.UploadObserveOnly),
		slog.Bool("defense.upload_record_only", !allowImmediate),
	)

	if !allowImmediate {
		return Decision{Kind: DecisionContinue}
	}
	if rc.Mode == ModeBlock && enforce {
		return s.srv.blockDecision(rc, "upload_probe", reason)
	}
	if rc.Mode == ModeShadow && enforce && s.srv.isShadowableRoute(rc.Path, rc.IsProtected) {
		rc.ShadowBodyPending = true
	}
	return Decision{Kind: DecisionContinue}
}
