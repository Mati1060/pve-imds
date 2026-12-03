// SPDX-FileCopyrightText: 2026 Mateusz Nowak
// SPDX-License-Identifier: AGPL-3.0-or-later

package jwtsvid

import (
	"fmt"
	"log/slog"
	"os"
	"regexp"
	"strings"

	"github.com/spf13/afero"

	"github.com/wyattanderson/pve-imds/internal/pvecluster"
)

// trustDomainRe is the character set the SPIFFE ID specification allows in a
// trust domain.
var trustDomainRe = regexp.MustCompile(`^[a-z0-9._-]+$`)

// ResolveTrustDomain returns the SPIFFE trust domain tokens are issued in.
//
// A configured value is used as is. Otherwise it is the cluster name from
// corosync.conf, which is the same on every node, so a VM's SPIFFE ID does
// not change when it migrates. Only a node that is not in a cluster falls
// back to its hostname, with a warning. The result is lowercased and must be
// a valid SPIFFE trust domain.
func ResolveTrustDomain(configured string, fsys afero.Fs, log *slog.Logger) (string, error) {
	td := configured
	if td == "" {
		name, ok, err := pvecluster.Name(fsys, pvecluster.DefaultCorosyncConfPath)
		if err != nil {
			return "", fmt.Errorf("jwtsvid: trust domain: %w", err)
		}
		if ok {
			td = name
		} else {
			host, err := os.Hostname()
			if err != nil {
				return "", fmt.Errorf("jwtsvid: trust domain: %w", err)
			}
			log.Warn("jwtsvid: node is not in a cluster and jwtsvid.trust_domain is unset; using the hostname as trust domain",
				"trust_domain", strings.ToLower(host))
			td = host
		}
	}

	td = strings.ToLower(td)
	if !trustDomainRe.MatchString(td) {
		return "", fmt.Errorf("jwtsvid: trust domain %q must match %s", td, trustDomainRe)
	}
	return td, nil
}
