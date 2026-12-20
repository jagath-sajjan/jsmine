package secrets

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"time"
)

// JWTInfo summarizes statically decoded JWT header and payload metadata.
// Signatures are never verified and no network call is ever made.
type JWTInfo struct {
	Algorithm string
	AlgNone   bool
	HasExp    bool
	Expired   bool
	ExpiresAt string
}

// InspectJWT decodes the header and payload segments of a JWT string without
// verifying the signature.
func InspectJWT(token string, now time.Time) (JWTInfo, bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return JWTInfo{}, false
	}
	hdrBytes, err := decodeBase64URL(parts[0])
	if err != nil {
		return JWTInfo{}, false
	}
	payBytes, err := decodeBase64URL(parts[1])
	if err != nil {
		return JWTInfo{}, false
	}

	var hdr map[string]any
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		return JWTInfo{}, false
	}
	var pay map[string]any
	if err := json.Unmarshal(payBytes, &pay); err != nil {
		return JWTInfo{}, false
	}

	info := JWTInfo{}
	if alg, ok := hdr["alg"].(string); ok {
		info.Algorithm = alg
		if strings.EqualFold(strings.TrimSpace(alg), "none") {
			info.AlgNone = true
		}
	}
	if expVal, ok := pay["exp"].(float64); ok && expVal > 0 {
		expTime := time.Unix(int64(expVal), 0).UTC()
		info.HasExp = true
		info.ExpiresAt = expTime.Format(time.RFC3339)
		info.Expired = now.After(expTime)
	}
	return info, true
}

// Summary formats a concise, non-sensitive description of decoded JWT metadata.
func (j JWTInfo) Summary() string {
	var tags []string
	if j.Algorithm != "" {
		tags = append(tags, "alg="+j.Algorithm)
	}
	if j.AlgNone {
		tags = append(tags, "INSECURE_ALG_NONE")
	}
	if j.HasExp {
		if j.Expired {
			tags = append(tags, "expired="+j.ExpiresAt)
		} else {
			tags = append(tags, "exp="+j.ExpiresAt)
		}
	}
	if len(tags) == 0 {
		return ""
	}
	return "jwt[" + strings.Join(tags, ", ") + "]"
}

func decodeBase64URL(seg string) ([]byte, error) {
	if b, err := base64.RawURLEncoding.DecodeString(seg); err == nil {
		return b, nil
	}
	return base64.URLEncoding.DecodeString(seg)
}
