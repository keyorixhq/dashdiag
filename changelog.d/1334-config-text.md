### Fixed
- A `services` entry in `.dsd.yaml` whose name or host contains a control character, a line break or a bidirectional formatting character is now rejected when the file is loaded, like an out-of-range port. The text of a policy file's parse and validation errors is also stripped of control characters before it is printed, since the parser can quote the offending value.
