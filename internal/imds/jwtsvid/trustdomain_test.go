// SPDX-FileCopyrightText: 2026 Mateusz Nowak
// SPDX-License-Identifier: AGPL-3.0-or-later

package jwtsvid

import (
	"os"
	"strings"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/wyattanderson/pve-imds/internal/pvecluster"
)

func clusterFs(t *testing.T, conf string) afero.Fs {
	t.Helper()
	fs := afero.NewMemMapFs()
	if conf != "" {
		require.NoError(t, afero.WriteFile(fs, pvecluster.DefaultCorosyncConfPath, []byte(conf), 0o640))
	}
	return fs
}

func TestResolveTrustDomainConfigured(t *testing.T) {
	td, err := ResolveTrustDomain("PX.Mati1060.com", clusterFs(t, "totem {\n cluster_name: px\n}\n"), nopLog)
	require.NoError(t, err)
	assert.Equal(t, "px.mati1060.com", td)
}

func TestResolveTrustDomainClusterName(t *testing.T) {
	td, err := ResolveTrustDomain("", clusterFs(t, "totem {\n  cluster_name: PX\n}\n"), nopLog)
	require.NoError(t, err)
	assert.Equal(t, "px", td)
}

func TestResolveTrustDomainStandalone(t *testing.T) {
	host, err := os.Hostname()
	require.NoError(t, err)

	td, err := ResolveTrustDomain("", clusterFs(t, ""), nopLog)
	require.NoError(t, err)
	assert.Equal(t, strings.ToLower(host), td)
}

func TestResolveTrustDomainInvalid(t *testing.T) {
	for _, v := range []string{"spiffe://px", "px/1", "px example"} {
		_, err := ResolveTrustDomain(v, clusterFs(t, ""), nopLog)
		assert.Error(t, err, v)
	}
}
