<div align="center">
  <img src="res/moon.png" width="76" alt="cloudredirect-moon">
  <h1>cloudredirect-moon</h1>
  <p>
    <a href="https://github.com/swwayps/cloudredirect-moon/releases/latest"><img src="https://img.shields.io/github/v/release/swwayps/cloudredirect-moon?style=flat-square&amp;label=version&amp;color=2563eb" alt="version"></a>
    <a href="https://github.com/swwayps/cloudredirect-moon/releases/latest"><img src="https://img.shields.io/badge/platform-Linux%20(x86__64)-2ECF5F?style=flat-square&amp;logo=linux&amp;logoColor=white" alt="platform"></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-64748b?style=flat-square" alt="license"></a>
  </p>
</div>

A Linux fork of [CloudRedirect](https://github.com/crghofficial/cloudredirect) built for [slsteam-moon](https://github.com/swwayps/slsteam-moon) and [Lumen](https://github.com/swwayps/lumen), adding Linux compatibility and stability fixes for the 64-bit `LD_PRELOAD` hook (`cloud_redirect.so`) and CLI (`cloud_redirect_cli`).

## Install

cloudredirect-moon is installed and managed automatically by [swwayps/luatools-moon](https://github.com/swwayps/luatools-moon) and configured through Lumen Settings.

## Build

Build a portable `x86_64` hook and CLI using Podman or Docker:

```bash
./build.sh
```

## Credits

Upstream:

- [CloudRedirect](https://github.com/crghofficial/cloudredirect) — Selectively11 and contributors, for the CloudRedirect hook this fork builds on.

## Support

Open an issue: https://github.com/swwayps/cloudredirect-moon/issues
