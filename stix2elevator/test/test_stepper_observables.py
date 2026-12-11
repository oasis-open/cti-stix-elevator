# internal
from stix2elevator.stix_stepper import step_bundle


def observation(number, objects):
    timestamp = "2021-03-01T00:00:00.000Z"
    return {
        "type": "observed-data",
        "id": "observed-data--00000000-0000-4000-8000-%012d" % number,
        "created": timestamp,
        "modified": timestamp,
        "first_observed": timestamp,
        "last_observed": timestamp,
        "number_observed": 1,
        "objects": objects,
    }


def test_repeated_observable_keeps_references_from_each_observation():
    results = step_bundle({"objects": [
        observation(1, {
            "0": {"type": "ipv4-addr", "value": "192.0.2.1"},
            "1": {"type": "domain-name", "value": "example.org", "resolves_to_refs": ["0"]},
        }),
        observation(2, {"3": {"value": "192.0.2.1", "type": "ipv4-addr"}}),
    ]})["objects"]

    assert [obj["type"] for obj in results] == [
        "ipv4-addr", "domain-name", "observed-data", "observed-data",
    ]
    ip, domain, first, second = results
    assert domain["resolves_to_refs"] == [ip["id"]]
    assert first["object_refs"] == [ip["id"], domain["id"]]
    assert second["object_refs"] == [ip["id"]]


def test_distinct_content_with_the_same_observable_id_is_preserved():
    records = [
        observation(i, {"0": {"type": "file", "name": "report", "mime_type": mime_type}})
        for i, mime_type in enumerate(("text/plain", "text/html", "text/html"), 1)
    ]
    objects = step_bundle({"objects": records})["objects"]
    files = [obj for obj in objects if obj["type"] == "file"]
    assert [obj["mime_type"] for obj in files] == ["text/plain", "text/html"]
    assert files[0]["id"] == files[1]["id"]
    assert [obj["object_refs"] for obj in objects if obj["type"] == "observed-data"] == [
        [files[0]["id"]], [files[0]["id"]], [files[0]["id"]],
    ]


def test_separate_bundles_each_receive_the_observable():
    for number in (1, 2):
        record = observation(number, {"0": {"type": "ipv4-addr", "value": "192.0.2.1"}})
        objects = step_bundle({"objects": [record]})["objects"]
        assert [obj["type"] for obj in objects] == ["ipv4-addr", "observed-data"]
