# Contributing to Git Security Scanner

Thank you for your interest in contributing to Git Security Scanner! This document provides guidelines for contributing to the project.

## Code of Conduct

By participating in this project, you agree to maintain a respectful and inclusive environment for all contributors.

## How to Contribute

### Reporting Issues

1. Check existing issues to avoid duplicates
2. Use issue templates when available
3. Provide clear descriptions with:
   - Steps to reproduce
   - Expected behavior
   - Actual behavior
   - Environment details (OS, versions)
   - Error messages and logs

### Suggesting Features

1. Open a discussion or issue
2. Describe the use case
3. Explain expected benefits
4. Consider implementation approach

### Submitting Pull Requests

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/your-feature`)
3. Make your changes
4. Test thoroughly
5. Commit with clear messages
6. Push to your fork
7. Open a pull request

## Development setup

Follow the README to install tools and run unit tests. Use only synthetic fixtures. Run
`scripts/e2e.sh` with the built tools on PATH and set IMAGE to the local image for container checks.
Run actionlint against the workflows. Include regression coverage for new detection rules and
both failure modes. Follow [release procedures](.github/workflows/README.md) for version updates.
Use the private process in SECURITY.md for sensitive issues.
