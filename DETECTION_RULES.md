# TraceGuard - Detection Rules

## Overview

This module provides signature-based detection of
suspicious SQL Injection and XSS patterns in decoded
HTTP request targets.

The module is designed for defensive log analysis.

## Detection Functions

### SQL Injection Detection

Function: detect_sql_injection(decoded: str) -> bool

Detection rules:

- SELECT * FROM
- INSERT INTO
- DELETE FROM

### XSS Detection

Function: detect_xss(decoded: str) -> bool

Detection rules:

- Script tag indicators
- Onerror attributes in an HTML tag context
- JavaScript URI indicators

## Input and Output

Input:
A decoded HTTP request target represented as a string.

Output:

- True: A suspicious pattern was detected.
- False: No defined pattern was detected.

## Detection Method

Both functions use regular expressions (Regex)
and case-insensitive matching through lowercase
conversion.

The functions operate independently and do not
send network requests, modify files, or execute
the detected content.

## Unit Testing

The test suite contains 23 test methods:

- 9 SQL Injection tests
- 10 XSS tests
- 4 combined detection tests

Run the tests using:

    python -m unittest discover -v

## Limitations

- Limited signature coverage.
- Possible false positives.
- Possible false negatives.
- Dependency on correct input decoding.
- No full SQL or HTML parsing.
- No server response analysis.
- No confirmation of successful attack execution.
- Request body analysis depends on log collection.

A False result does not guarantee that the
request is safe.

## Integration

The main detection system should provide decoded
request targets to both detection functions.

Each function returns an independent Boolean
result.

Full integration testing with Apache and DVWA
is still required.

## Future Improvements

- Expand detection coverage.
- Improve contextual analysis.
- Evaluate false positive and false negative rates.
- Validate detection using controlled lab data.