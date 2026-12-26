package metrics

import "context"

// Caller is the helper client/direct-caller shape (kept here so metrics does
// not import the helper package, which imports metrics).
type Caller interface {
	Call(ctx context.Context, op string, in, out any) error
}

// HelperSource implements StatsSource and ClientsSource over typed helper ops.
type HelperSource struct{ C Caller }

func (h HelperSource) Dump(ctx context.Context) (StatsDump, error) {
	var d StatsDump
	err := h.C.Call(ctx, "stats.dump", struct{}{}, &d)
	return d, err
}

func (h HelperSource) Clients(ctx context.Context) (ClientsSnapshot, error) {
	var c ClientsSnapshot
	err := h.C.Call(ctx, "stats.clients", struct{}{}, &c)
	return c, err
}
