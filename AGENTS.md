# Repository Guidelines

- Verify test runner and toolchain versions across both local and CI environments before choosing a test framework; for zero-dependency Windows PowerShell 5.1 repos, prefer the built-in `tests/Run-Tests.ps1` runner over Pester to avoid v3/v5 incompatibilities.
