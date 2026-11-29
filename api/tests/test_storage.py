import io

import pytest

from checkam import storage


class FakeS3:
    """Just enough of the S3 client for the store: objects in a dict, listing in pages."""

    def __init__(self):
        self.objects = {}

    def put_object(self, Bucket, Key, Body):
        self.objects[(Bucket, Key)] = Body

    def get_object(self, Bucket, Key):
        return {"Body": io.BytesIO(self.objects[(Bucket, Key)])}

    def delete_object(self, Bucket, Key):
        self.objects.pop((Bucket, Key), None)

    def list_objects_v2(self, Bucket, Prefix="", ContinuationToken=None):
        keys = sorted(k for b, k in self.objects if b == Bucket and k.startswith(Prefix))
        start = int(ContinuationToken or 0)
        page = keys[start:start + 2]
        more = start + 2 < len(keys)
        return {"Contents": [{"Key": k} for k in page], **({"NextContinuationToken": str(start + 2)} if more else {})}


def exercise(store):
    store.put("backups/a.zip", b"one")
    store.put("backups/b.zip", b"two")
    store.put("backups/c.zip", b"three")
    store.put("other/x.txt", b"x")
    assert store.get("backups/b.zip") == b"two"
    assert store.list("backups/") == ["backups/a.zip", "backups/b.zip", "backups/c.zip"]
    store.delete("backups/a.zip")
    assert store.list("backups/") == ["backups/b.zip", "backups/c.zip"]


def test_the_local_store_keeps_lists_and_deletes_and_never_leaves_its_folder(tmp_path):
    store = storage.LocalObjectStore(tmp_path)
    exercise(store)
    with pytest.raises(ValueError):
        store.put("../outside.txt", b"no")


def test_the_s3_store_works_the_same_way_through_any_s3_compatible_client_such_as_obs():
    store = storage.S3ObjectStore("https://obs.example.com", "checkam-backups", "k", "s", client=FakeS3())
    exercise(store)
    assert "checkam-backups" in store.where


def test_without_settings_there_is_no_cloud_store(monkeypatch):
    monkeypatch.delenv("CHECKAM_OBS_ENDPOINT", raising=False)
    monkeypatch.delenv("CHECKAM_OBS_BUCKET", raising=False)
    assert storage.cloud_store() is None
