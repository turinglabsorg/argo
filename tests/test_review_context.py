import json

import pytest
from test_providers import endpoint

from argo.agent_models import ReviewError, review_response


def test_complete_before_and_after_context_fits_or_fails_without_truncation():
    lockfile = "dependency@1.2.3:\n  version 1.2.3\n" * 5500
    context = {"before": {"lockfile": lockfile, "source": "return True"},
               "after": {"lockfile": lockfile, "source": "return owner == actor"}}
    messages = [{"role": "system", "content": "Assess the complete source and dependency snapshots."},
                {"role": "user", "content": json.dumps(context)}]
    schema = {"type": "object", "properties": {"ok": {"type": "boolean"}}, "required": ["ok"]}
    with endpoint("openai", metadata={"context_length": 262144}) as (profile, requests):
        assert review_response(profile, messages, schema, lambda: None) == {"ok": True}
    chats = [r for r in requests if r["path"].endswith("/chat/completions")]
    assert len(chats) == 1
    assert chats[0]["body"]["messages"][1:] == messages
    with endpoint("openai", metadata={"context_length": 1024}) as (profile, requests):
        with pytest.raises(ReviewError, match="Model context is full") as error:
            review_response(profile, messages, schema, lambda: None)
    assert error.value.category == "context"
    assert not [r for r in requests if r["path"].endswith("/chat/completions")]
