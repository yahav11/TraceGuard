import unittest
from detection_rules import (
    detect_sql_injection,
    detect_xss,
    detect_command_injection
)


class TestSQLInjection(unittest.TestCase):

    def test_normal_input(self):
        decoded = "/search?id=2"
        result = detect_sql_injection(decoded)
        self.assertFalse(result)

    def test_suspicious_input(self):
        decoded = "/search?id=insert into"
        result = detect_sql_injection(decoded)
        self.assertTrue(result)

    def test_empty_input(self):
        decoded = ""
        result = detect_sql_injection(decoded)
        self.assertFalse(result)
    def test_case_insensitive(self):
        self.assertTrue(detect_sql_injection("delete from"))
        self.assertTrue(detect_sql_injection("DELETE FROM"))
        self.assertTrue(detect_sql_injection("DeLeTe FrOm"))
    def test_whitespace_input(self):
        self.assertFalse(detect_sql_injection("   "))

    def test_false_positives(self):
        self.assertFalse(detect_sql_injection("select"))
        self.assertFalse(detect_sql_injection("selection"))
        self.assertFalse(detect_sql_injection("delete my account"))
        self.assertFalse(detect_sql_injection("/search?q=database"))
    def test_return_type(self):
        self.assertIsInstance(detect_sql_injection("/search?id=2"), bool)
        self.assertIsInstance(detect_sql_injection("insert into"), bool)
        self.assertIsInstance(detect_sql_injection(""), bool)
    def test_legitimate_sentence(self):
        decoded = "/search?q=Please select a product from our catalog"
        result = detect_sql_injection(decoded)
        self.assertFalse(result)
    def test_select_pattern(self):
        decoded = "select * from"
        result = detect_sql_injection(decoded)
        self.assertTrue(result)

class TestXSS(unittest.TestCase):

    def test_normal_input(self):
        decoded = "/welcome?name=David"
        result = detect_xss(decoded)
        self.assertFalse(result)

    def test_script_tag(self):
        self.assertTrue(detect_xss("<script>"))

    def test_event_handler(self):
        self.assertFalse(detect_xss("onerror="))
        self.assertTrue(detect_xss("<img onerror="))

    def test_javascript_uri(self):
        self.assertTrue(detect_xss("javascript:"))
    def test_empty_input(self):
        self.assertFalse(detect_xss(""))

    def test_whitespace_input(self):
        self.assertFalse(detect_xss("   "))
    def test_case_insensitive(self):
        self.assertTrue(detect_xss("<script>"))
        self.assertTrue(detect_xss("<SCRIPT>"))
        self.assertTrue(detect_xss("<ScRiPt>"))
        self.assertTrue(detect_xss("<IMG ONERROR="))
        self.assertTrue(detect_xss("JavaScript:"))
    def test_false_positives(self):
        self.assertFalse(detect_xss("javascript"))
        self.assertFalse(detect_xss("script"))
        self.assertFalse(detect_xss("<p>Hello</p>"))
        self.assertFalse(detect_xss("<description>"))
        self.assertFalse(detect_xss("onerror"))
        self.assertFalse(detect_xss("123456"))
    def test_return_type(self):
        self.assertIsInstance(detect_xss("/welcome?name=David"), bool)
        self.assertIsInstance(detect_xss("<script>"), bool)
        self.assertIsInstance(detect_xss(""), bool)
    def test_legitimate_sentence(self):
        decoded = "/search?q=What does onerror = mean"
        result = detect_xss(decoded)
        self.assertFalse(result)

class TestCombinedDetection(unittest.TestCase):

    def test_normal_input(self):
        decoded = "/welcome?name=David"

        self.assertFalse(detect_sql_injection(decoded))
        self.assertFalse(detect_xss(decoded))

    def test_sql_only(self):
        decoded = "select * from"

        self.assertTrue(detect_sql_injection(decoded))
        self.assertFalse(detect_xss(decoded))

    def test_xss_only(self):
        decoded = "<script>"

        self.assertFalse(detect_sql_injection(decoded))
        self.assertTrue(detect_xss(decoded))

    def test_both_patterns(self):
        decoded = "select * from <script>"

        self.assertTrue(detect_sql_injection(decoded))
        self.assertTrue(detect_xss(decoded))

class TestCommandInjection(unittest.TestCase):

    def test_normal_ip(self):
        self.assertFalse(
            detect_command_injection("127.0.0.1")
        )

    def test_empty_input(self):
        self.assertFalse(
            detect_command_injection("")
        )

    def test_normal_text(self):
        self.assertFalse(
            detect_command_injection("Hello World")
        )

    def test_semicolon(self):
        self.assertTrue(
            detect_command_injection("; whoami")
        )

    def test_and_operator(self):
        self.assertTrue(
            detect_command_injection("&& id")
        )

    def test_or_operator(self):
        self.assertTrue(
            detect_command_injection("|| pwd")
        )

    def test_command_substitution(self):
        self.assertTrue(
            detect_command_injection("$(id)")
        )

    def test_backticks(self):
        self.assertTrue(
            detect_command_injection("`id`")
        )

    def test_case_insensitive(self):
        self.assertTrue(
            detect_command_injection("; WHOAMI")
        )

    def test_semicolon_only(self):
        self.assertFalse(
            detect_command_injection(";")
        )