package helper

import (
	"context"
	"errors"
	"strings"

	"yasuradns/internal/config"
	"yasuradns/internal/update"
)

type PanelUpdateCheckResult struct {
	Current    string          `json:"current"`
	Configured bool            `json:"configured"`
	Newer      bool            `json:"newer"`
	Latest     *update.Release `json:"latest,omitempty"`
}

type PanelUpdateInput struct {
	Version string `json:"version"`
}

// panelUpdateCheck runs here, not in the web process, so an optional GitHub
// token stays readable by root only.
func (s *server) panelUpdateCheck(ctx context.Context) (PanelUpdateCheckResult, error) {
	res := PanelUpdateCheckResult{Current: config.Version}
	src, err := update.DefaultSource()
	if errors.Is(err, update.ErrNotConfigured) {
		return res, nil
	}
	if err == nil {
		var rel update.Release
		if rel, err = src.Latest(ctx); err == nil {
			res.Configured, res.Latest, res.Newer = true, &rel, update.Newer(rel.Version, res.Current)
			return res, nil
		}
	}
	return res, &RemoteError{Code: "update_check_failed", Message: err.Error()}
}

// panelUpdate only starts the separate unit: the update stops this helper.
func (s *server) panelUpdate(ctx context.Context, in PanelUpdateInput) (ServiceResult, error) {
	if !update.Newer(in.Version, config.Version) {
		return ServiceResult{}, &RemoteError{Code: "invalid_version", Message: "versi tidak valid atau tidak lebih baru dari yang terpasang"}
	}
	if out, err := s.deps.Env.Run(ctx, s.systemctl(), "start", "--no-block", "yasuradns-update@"+in.Version+".service"); err != nil {
		return ServiceResult{}, &RemoteError{Code: "update_failed", Message: strings.TrimSpace(out + " " + err.Error())}
	}
	return ServiceResult{OK: true}, nil
}
