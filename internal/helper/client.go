package helper

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"time"

	"yasuradns/internal/apply"
	"yasuradns/internal/blocklist"
)

type Client struct {
	Socket string
	Token  string
}

func (c *Client) Call(ctx context.Context, op string, in, out any) error {
	return c.call(ctx, Request{Op: op}, op, in, out)
}

func (c *Client) Apply(ctx context.Context, req apply.Request, emit func(apply.Step)) (apply.Result, error) {
	reqCopy := req
	r := Request{Op: OpConfigApply, Token: c.Token, Apply: &reqCopy}
	conn, err := c.dial(ctx)
	if err != nil {
		return apply.Result{}, err
	}
	defer conn.Close()
	if err := writeFrame(conn, r); err != nil {
		return apply.Result{}, err
	}
	sc := bufio.NewScanner(conn)
	sc.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)
	for sc.Scan() {
		var f Frame
		if err := json.Unmarshal(sc.Bytes(), &f); err != nil {
			return apply.Result{}, fmt.Errorf("decode frame: %w", err)
		}
		switch f.Type {
		case "step":
			if f.Step != nil && emit != nil {
				emit(*f.Step)
			}
		case "error":
			return apply.Result{}, &RemoteError{Code: f.Code, Message: f.Error}
		case "result":
			var res apply.Result
			if f.Result != nil {
				if err := json.Unmarshal(*f.Result, &res); err != nil {
					return apply.Result{}, err
				}
			}
			return res, nil
		}
	}
	if err := sc.Err(); err != nil {
		return apply.Result{}, err
	}
	return apply.Result{}, fmt.Errorf("helper closed connection without result")
}

func (c *Client) Run(ctx context.Context, opts blocklist.RunOptions, emit func(string)) (blocklist.RunSummary, error) {
	if emit == nil {
		emit = func(string) {}
	}
	req := Request{
		Op:    OpBlocklistUpd,
		Token: c.Token,
		In: mustJSON(BlocklistUpdateInput{
			Sources:         opts.Sources,
			LocalBlacklist:  opts.LocalBlacklist,
			SourceCachePath: opts.SourceCachePath,
			StagingDir:      opts.StagingDir,
			CDBTarget:       opts.CDBTarget,
			CDBPrev:         opts.CDBPrev,
			MinDomains:      opts.MinDomains,
			MinBytes:        opts.MinBytes,
			AntiShrinkPct:   opts.AntiShrinkPct,
			Fetch:           opts.Fetch,
			JobID:           opts.JobID,
			ActorID:         opts.ActorID,
		}),
	}
	conn, err := c.dial(ctx)
	if err != nil {
		return blocklist.RunSummary{}, err
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	if err := writeFrame(conn, req); err != nil {
		return blocklist.RunSummary{}, err
	}
	sc := bufio.NewScanner(conn)
	sc.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)
	for sc.Scan() {
		var f Frame
		if err := json.Unmarshal(sc.Bytes(), &f); err != nil {
			return blocklist.RunSummary{}, fmt.Errorf("decode frame: %w", err)
		}
		switch f.Type {
		case "log":
			emit(f.Text)
		case "error":
			return blocklist.RunSummary{}, &RemoteError{Code: f.Code, Message: f.Error}
		case "result":
			var sum blocklist.RunSummary
			if f.Result != nil {
				if err := json.Unmarshal(*f.Result, &sum); err != nil {
					return blocklist.RunSummary{}, err
				}
			}
			return sum, nil
		}
	}
	if err := sc.Err(); err != nil {
		return blocklist.RunSummary{}, err
	}
	return blocklist.RunSummary{}, fmt.Errorf("helper closed connection without result")
}

func mustJSON(v any) json.RawMessage {
	b, _ := json.Marshal(v)
	return b
}

func (c *Client) dial(ctx context.Context) (net.Conn, error) {
	if _, has := ctx.Deadline(); !has {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 60*time.Second)
		defer cancel()
	}
	d := &net.Dialer{}
	return d.DialContext(ctx, "unix", c.Socket)
}

func (c *Client) call(ctx context.Context, base Request, op string, in, out any) error {
	req := base
	req.Token = c.Token
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		req.In = b
	}
	conn, err := c.dial(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := writeFrame(conn, req); err != nil {
		return err
	}
	sc := bufio.NewScanner(conn)
	sc.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)
	if !sc.Scan() {
		if err := sc.Err(); err != nil {
			return err
		}
		return fmt.Errorf("helper closed connection without response")
	}
	var f Frame
	if err := json.Unmarshal(sc.Bytes(), &f); err != nil {
		return err
	}
	if f.Type == "error" {
		return &RemoteError{Code: f.Code, Message: f.Error}
	}
	if f.Type != "result" || f.Result == nil {
		return fmt.Errorf("unexpected frame type %q", f.Type)
	}
	if out != nil {
		return json.Unmarshal(*f.Result, out)
	}
	return nil
}
