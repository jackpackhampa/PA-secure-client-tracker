"""Unit tests for the reusable validation helpers in app.py."""

from app import required_text, one_of, validate


class TestRequiredText:

    def test_valid_value_returns_none(self):
        assert required_text('Title', 'Fine', max_length=10) is None

    def test_empty_value_is_required(self):
        assert required_text('Title', '') == 'Title is required.'

    def test_none_value_is_required(self):
        assert required_text('Title', None) == 'Title is required.'

    def test_over_max_length(self):
        assert required_text('Title', 'x' * 11, max_length=10) == \
            'Title must be 10 characters or fewer.'

    def test_exactly_max_length_is_valid(self):
        assert required_text('Title', 'x' * 10, max_length=10) is None

    def test_under_min_length(self):
        assert required_text('Password', 'short', min_length=8) == \
            'Password must be at least 8 characters.'

    def test_exactly_min_length_is_valid(self):
        assert required_text('Password', 'x' * 8, min_length=8) is None

    def test_no_limits_accepts_any_non_empty_value(self):
        assert required_text('Notes', 'x' * 100_000) is None


class TestOneOf:

    def test_allowed_value_returns_none(self):
        assert one_of('Severity', 'High', ('Low', 'High')) is None

    def test_disallowed_value_lists_options(self):
        assert one_of('Severity', 'Critical', ('Low', 'High')) == \
            'Severity must be one of: Low, High.'

    def test_comparison_is_case_sensitive(self):
        assert one_of('Severity', 'high', ('Low', 'High')) is not None


class TestValidate:

    def test_all_valid_returns_empty_list(self):
        assert validate(None, None) == []

    def test_collects_messages_in_order(self):
        assert validate('First.', None, 'Second.') == ['First.', 'Second.']
