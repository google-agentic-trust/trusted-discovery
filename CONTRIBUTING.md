# Contributing to `trusted-discovery`

We welcome contributions to `trusted-discovery`! Please review the guidelines below before opening an issue or pull request.

## Contributor License Agreement (CLA)

Contributions to this project must be accompanied by a [Contributor License Agreement](https://cla.developers.google.com/about) (CLA). You (or your employer) retain the copyright to your contribution; this simply gives us permission to use and redistribute your contributions as part of the project.

If you or your current employer have already signed the Google CLA (even if it was for a different project), you probably do not need to sign it again.

Visit <https://cla.developers.google.com/> to see your current agreements or to sign a new one.

## Code Reviews

All submissions, including submissions by project members, require review. We use GitHub pull requests for this purpose. Consult [GitHub Help](https://help.github.com/articles/about-pull-requests/) for more information on using pull requests.

## Development & Verification

Before submitting a pull request, ensure formatting, static analysis, and unit tests pass:

```bash
gofmt -s -w .
go vet ./...
go test -race ./...
```

## Community Guidelines

This project follows [Google's Open Source Community Guidelines](https://opensource.google/conduct/).
