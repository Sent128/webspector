# Security

Webspector handles logs, source code and access tokens, so we take reports seriously.

## Report a problem

Please report it privately with [GitHub's form](https://github.com/Sent128/webspector/security/advisories/new) instead of a public issue. Include the version, your system and the steps to reproduce it. Use made-up secrets in your examples.

These matter most:

- A secret or personal data that reaches a model, a report or the database although a rule should have caught it
- A way to send data without a preview, or to a place other than the one shown
- A connection that leaves the network in offline mode
- A way to make the app change a file in a workspace, or anything on a remote system
- A log, website or repository that makes the app run code

A kind of secret that no rule covers yet is a normal issue. Add a made-up example of its format.

## Supported versions

Only the latest release gets fixes.
