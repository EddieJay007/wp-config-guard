# Contributing

Contributions, reports of false positives, and improvements to documentation are welcome.

1. Create an issue with the rule ID, expected result, actual result, and a small **synthetic** configuration showing the issue.
2. Fork the repository, create a branch, and make a focused change.
3. Run `python3 -m unittest discover -s tests -v`.
4. Add regression tests for code changes and update the rule table if behavior changes.
5. Open a pull request explaining the reason for the change.

Never attach a real `wp-config.php`, access token, password, authentication key,
salt, production hostname, or unredacted log. Only use fictional fixtures.
Do not add network probes or PHP execution to this tool. New security rules
should cite official WordPress documentation, distinguish uncertainty from
confirmed literal settings, and keep reports free of input values.
