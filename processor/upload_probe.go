package processor

import (
	"bytes"
	"encoding/binary"
	"io"
	"log/slog"
	"mime"
	"mime/multipart"
	"strings"
)

const (
	maxMultipartInspectParts   = 16
	maxMultipartMagicPeekBytes = 512
	maxMultipartFilenameLogLen = 96
)

var (
	// executableUploadExtensions matches server-side script, IIS handler, config, and executable
	// extensions case-insensitively to catch upload-filter case-bypass probes (e.g. x.ASHX, a.aspX).
	executableUploadExtensions = map[string]struct{}{
		"ashx": {}, "aspx": {}, "asmx": {}, "asp": {}, "asax": {}, "ascx": {},
		"svc": {}, "cshtml": {}, "soap": {},
		"php": {}, "phtml": {}, "php3": {}, "php4": {}, "php5": {}, "phar": {},
		"jsp": {}, "jspx": {}, "cgi": {}, "pl": {}, "sh": {}, "bat": {}, "cmd": {},
		"ps1": {}, "exe": {}, "dll": {}, "com": {}, "msi": {}, "vbs": {}, "hta": {},
		"config": {}, "htaccess": {},
	}

	// benignDocumentExtensions lists upload extensions where an executable or server-script magic
	// header (MZ, ELF, Mach-O, <?php, <%@, #!) indicates a disguised tool/webshell payload.
	benignDocumentExtensions = map[string]struct{}{
		"jpg": {}, "jpeg": {}, "png": {}, "gif": {}, "webp": {}, "bmp": {},
		"pdf": {}, "txt": {}, "csv": {}, "doc": {}, "docx": {}, "xls": {}, "xlsx": {},
	}
)

type multipartUploadInfo struct {
	filenames  []string
	suspicious bool
	reason     string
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
	if base == "web.config" || base == ".htaccess" {
		return "executable_extension", true
	}
	if dot := strings.LastIndexByte(base, '.'); dot >= 0 && dot+1 < len(base) {
		ext := base[dot+1:]
		if _, bad := executableUploadExtensions[ext]; bad {
			return "executable_extension", true
		}
	}
	return "", false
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
	if bytes.HasPrefix(trimmed, []byte("#!")) || bytes.HasPrefix(trimmed, []byte("<%@")) {
		return true
	}
	low := bytes.ToLower(trimmed)
	return bytes.HasPrefix(low, []byte("<?php"))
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
			low := strings.ToLower(strings.TrimSpace(rawFilename))
			if dot := strings.LastIndexByte(low, '.'); dot >= 0 && dot+1 < len(low) {
				if _, isDoc := benignDocumentExtensions[low[dot+1:]]; isDoc {
					n, _ := io.ReadFull(part, headBuf[:])
					if n > 0 && hasExecutableOrScriptMagic(headBuf[:n]) {
						out.suspicious = true
						out.reason = "magic_mismatch"
					}
				}
			}
		}
		_ = part.Close()
	}
	return out
}

// UploadProbeStage detects suspicious multipart file uploads (case-bypass executable/IIS handler
// extensions like .ASHX, path-traversal/null-byte filenames, and PE/ELF/script magic bytes
// disguised as images/documents) on body-inspected routes.
type UploadProbeStage struct{ srv *Server }

func (s *UploadProbeStage) Name() string { return "upload_probe" }

func (s *UploadProbeStage) OnRequestBody(rc *RequestContext) Decision {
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
	enforce := !crossOrigin && !ambiguousBrowser && rc.Mode != ModeObserve

	ipReason := "upload_probe:" + reason
	if !enforce {
		ipReason = "upload_probe_observed:" + reason
	}
	s.srv.publishCanaryIPTaint(rc, ipReason)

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
	)

	if rc.Mode == ModeBlock && enforce {
		return s.srv.blockDecision(rc, "upload_probe", reason)
	}
	if rc.Mode == ModeShadow && enforce && s.srv.isShadowableRoute(rc.Path, rc.IsProtected) {
		rc.ShadowBodyPending = true
	}
	return Decision{Kind: DecisionContinue}
}
