// SPDX-FileCopyrightText: 2026 Mateusz Nowak
// SPDX-License-Identifier: AGPL-3.0-or-later

package pvecluster

import (
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const corosyncConf = `logging {
  debug: off
  to_syslog: yes
}

nodelist {
  node {
    name: px1
    nodeid: 1
    quorum_votes: 1
    ring0_addr: 10.0.0.1
  }
}

totem {
  cluster_name: px
  config_version: 3
  interface {
    linknumber: 0
  }
  ip_version: ipv4-6
  secauth: on
  version: 2
}
`

func TestName(t *testing.T) {
	fs := afero.NewMemMapFs()
	require.NoError(t, afero.WriteFile(fs, DefaultCorosyncConfPath, []byte(corosyncConf), 0o640))

	name, ok, err := Name(fs, DefaultCorosyncConfPath)
	require.NoError(t, err)
	assert.True(t, ok)
	assert.Equal(t, "px", name)
}

func TestNameStandalone(t *testing.T) {
	name, ok, err := Name(afero.NewMemMapFs(), DefaultCorosyncConfPath)
	require.NoError(t, err)
	assert.False(t, ok)
	assert.Empty(t, name)
}

func TestNameMissingKey(t *testing.T) {
	fs := afero.NewMemMapFs()
	require.NoError(t, afero.WriteFile(fs, DefaultCorosyncConfPath, []byte("totem {\n  version: 2\n}\n"), 0o640))

	_, ok, err := Name(fs, DefaultCorosyncConfPath)
	require.NoError(t, err)
	assert.False(t, ok)
}
