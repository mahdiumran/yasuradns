package helper

import (
	"context"
	"errors"
	"strings"

	"yasuradns/internal/render"
)

// RestoreFirewall reloads the panel's nftables tables that the kernel lost, which happens at
// every boot. It acts only on files a panel Apply wrote, so a legacy panel's rules are left
// alone, and it never replaces a table that is still loaded.
func (c DirectCaller) RestoreFirewall(ctx context.Context) error {
	s := newRuntimeServer(c.Deps)
	missing := func(table string) bool {
		out, err := s.deps.Env.Run(ctx, nftBin, "list", "table", "inet", table)
		return err != nil && nftNotFound(out+" "+err.Error())
	}
	set, err := s.deps.Env.ReadFile(s.deps.Paths.ClientSet4())
	if err != nil || !strings.HasPrefix(string(set), render.Header) {
		return nil
	}
	var errs []error
	if missing("yasuradns_dns") {
		_, err := s.nftApply(ctx, NftApplyInput{})
		errs = append(errs, err)
	}
	if conf, err := s.deps.Env.ReadFile(s.deps.Paths.TProxyConf()); err == nil && tproxyConfigUsable(string(conf)) && missing(tproxyTable) {
		_, err := s.tproxyApply(ctx, TProxyApplyInput{})
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}
