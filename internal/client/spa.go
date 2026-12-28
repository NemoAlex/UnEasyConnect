package client

import (
	"context"
	"strings"

	"uneasyconnect/internal/atrustspa"
	"uneasyconnect/internal/protocol"
)

const spaCodeKey = "vpn.atrust.spa_code"

// Prompt only on a manual connection or probe. A certificate retry reuses the
// same credential snapshot, even if the configured source has changed.
func (c *Config) prepareSPA(ctx context.Context, probeUI ChallengeUI) error {
	if c.spaAddress == "" {
		return nil
	}
	if c.spaCode == "" && !c.sources[spaCodeKey].Present() {
		ch := protocol.Challenge{Kind: "spa", Message: c.spaAddress}
		var code string
		var err error
		if probeUI != nil {
			ch.Kind = "spa-probe"
			code, err = probeUI.PromptChallenge(ctx, c.profilePath, ch)
		} else {
			code, err = c.challenge(ctx, ch)
		}
		if err != nil {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		c.spaCode = strings.TrimSpace(code)
		if c.spaCode == "" {
			return context.Canceled
		}
	}
	var err error
	c.spaCode, err = atrustspa.CodeForGateway(c.spaAddress, c.spaCode)
	return err
}

// A managed file can rotate while a tunnel is up. Read the authorized source
// only at a new session boundary. Do not replay commands, which may issue a
// new code or have other side effects, in a background retry loop.
func (c *Config) refreshSPA(ctx context.Context) error {
	src := c.sources[spaCodeKey]
	if c.spaAddress == "" || src.File == "" && src.Env == "" {
		return nil
	}
	c.spaCode = ""
	delete(c.resolved, spaCodeKey)
	raw, err := readSource(ctx, src, c.profilePath, spaCodeKey)
	if err != nil {
		return err
	}
	code, err := atrustspa.CodeForGateway(c.spaAddress, raw)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	c.spaCode = code
	if c.resolved != nil {
		c.resolved[spaCodeKey] = raw
	}
	return nil
}
