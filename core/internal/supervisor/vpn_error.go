package supervisor

import "regexp"

// Remove entire subscription/node URIs: the path or fragment can itself be a secret.
var (
	vpnURI        = regexp.MustCompile(`(?i)[a-z][a-z0-9+.-]*://[^\s"'<>]+`)
	vpnSecret     = regexp.MustCompile(`(?i)\b(?:[\w-]*(?:password|passwd|token|secret|uuid|auth|key)|username|authorization|cookie|psk|pwd)\b["']?\s*[:=]\s*(?:"(?:\\.|[^"\\])*"|'[^']*'|[^\r\n,;]+)`)
	vpnCredential = regexp.MustCompile(`(?i)\b(?:bearer|basic)\s+\S+|\b[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\b|[^\s/:@]+:[^\s@]+@`)
)

func safeVPNError(message string) string {
	message = vpnURI.ReplaceAllString(message, "[URL]")
	message = vpnSecret.ReplaceAllString(message, "[redacted]")
	return vpnCredential.ReplaceAllString(message, "[redacted]")
}

// ReportVPNError covers Android failures before the router gets a descriptor.
func (s *Supervisor) ReportVPNError(message string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.mobile != nil && s.mobile.device == nil && !s.starting {
		s.coreState, s.lastError, s.startedAt = "error", safeVPNError(message), 0
	}
}
