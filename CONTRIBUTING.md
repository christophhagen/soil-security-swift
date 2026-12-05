# Contributing to SOIL Security (Swift)

Thank you for considering a contribution to SOIL Security in Swift. This repository provides
security features for [SOIL](https://github.com/DLR-RB/soil-documentation) connections, built
on [SOIL Core](https://github.com/DLR-RB/soil-core-swift). Contributions can range from a typo
fix in the README to new authentication methods — all of them are valuable.

This document explains how to contribute and the agreements that apply to contributions.

## How to contribute

1. **Small changes** — feel free to open a pull request directly for documentation fixes,
   small bug fixes, or clarifications.
2. **Large or behavioural changes** — please open an *issue* first to describe the proposal, or
   start a discussion in an existing issue. This avoids duplicated work and ensures the change
   aligns with the SOIL design before you spend time implementing it.
3. **Questions** — use the issue tracker. It keeps the conversation searchable for others.

### Setting up locally

```sh
swift build   # compile the library
swift test    # run the test suite (recommended before opening a pull request)
```

### Opening a pull request

- Keep the change focused; make one logical change per pull request.
- Add or update tests to cover the change.
- Update the [`Readme.md`](Readme.md) if the change affects the public API or usage examples.
- Write a clear, descriptive pull request title and body explaining **what** changed and **why**.
- If the change introduces a public API addition, document it with DocC-style comments.

## License

By contributing to this repository, you agree that your contributions are licensed under the
[MIT License](LICENSE.txt).

## Acknowledgements

This work follows the contributing practices of the broader SOIL project. See the
[SOIL documentation repository](https://github.com/DLR-RB/soil-documentation) for the
underlying concepts.
