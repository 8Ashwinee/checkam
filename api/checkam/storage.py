"""Where copies of the data live: a folder on the disk, or an object store such as Huawei Cloud OBS (which speaks the S3 protocol).

The rest of CheckAm asks for an ObjectStore and never knows which one it got. Backups use it today; the archive of old checks can use
it the same way. Configure the cloud one with CHECKAM_OBS_ENDPOINT, CHECKAM_OBS_BUCKET, CHECKAM_OBS_ACCESS_KEY and CHECKAM_OBS_SECRET_KEY
(for Huawei Cloud OBS the endpoint looks like https://obs.af-south-1.myhuaweicloud.com); without them everything stays on the local disk."""
from abc import ABC, abstractmethod
from pathlib import Path

from . import config


class ObjectStore(ABC):
    """A place to keep named blobs of bytes."""

    @abstractmethod
    def put(self, key: str, data: bytes) -> None: ...

    @abstractmethod
    def get(self, key: str) -> bytes: ...

    @abstractmethod
    def list(self, prefix: str = "") -> list[str]: ...

    @abstractmethod
    def delete(self, key: str) -> None: ...

    def put_file(self, key: str, path: Path) -> None:
        self.put(key, Path(path).read_bytes())

    @property
    def where(self) -> str:
        return self.__class__.__name__


class LocalObjectStore(ObjectStore):
    def __init__(self, root: Path):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)

    def _path(self, key: str) -> Path:
        p = (self.root / key).resolve()
        if self.root.resolve() not in p.parents and p != self.root.resolve():
            raise ValueError("key leaves the store")
        return p

    def put(self, key: str, data: bytes) -> None:
        p = self._path(key)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)

    def get(self, key: str) -> bytes:
        return self._path(key).read_bytes()

    def list(self, prefix: str = "") -> list[str]:
        base = self.root.resolve()
        return sorted(str(f.relative_to(base)).replace("\\", "/") for f in base.rglob("*") if f.is_file() and str(f.relative_to(base)).replace("\\", "/").startswith(prefix))

    def delete(self, key: str) -> None:
        self._path(key).unlink(missing_ok=True)

    @property
    def where(self) -> str:
        return f"local folder {self.root}"


class S3ObjectStore(ObjectStore):
    """Any S3-compatible service: Huawei Cloud OBS, MinIO, Amazon S3."""

    def __init__(self, endpoint: str, bucket: str, access_key: str, secret_key: str, region: str = "", client=None):
        self.bucket = bucket
        self.endpoint = endpoint
        if client is None:
            import boto3  # only needed when a cloud store is configured
            client = boto3.client("s3", endpoint_url=endpoint, aws_access_key_id=access_key, aws_secret_access_key=secret_key, region_name=region or None)
        self.client = client

    def put(self, key: str, data: bytes) -> None:
        self.client.put_object(Bucket=self.bucket, Key=key, Body=data)

    def get(self, key: str) -> bytes:
        return self.client.get_object(Bucket=self.bucket, Key=key)["Body"].read()

    def list(self, prefix: str = "") -> list[str]:
        out, token = [], None
        while True:
            kw = {"Bucket": self.bucket, "Prefix": prefix, **({"ContinuationToken": token} if token else {})}
            page = self.client.list_objects_v2(**kw)
            out += [o["Key"] for o in page.get("Contents", [])]
            token = page.get("NextContinuationToken")
            if not token:
                return sorted(out)

    def delete(self, key: str) -> None:
        self.client.delete_object(Bucket=self.bucket, Key=key)

    @property
    def where(self) -> str:
        return f"{self.endpoint} bucket {self.bucket}"


def cloud_store() -> ObjectStore | None:
    """The configured cloud object store (for example Huawei Cloud OBS), or None."""
    endpoint, bucket = config.env("CHECKAM_OBS_ENDPOINT"), config.env("CHECKAM_OBS_BUCKET")
    if not (endpoint and bucket):
        return None
    return S3ObjectStore(endpoint, bucket, config.env("CHECKAM_OBS_ACCESS_KEY"), config.env("CHECKAM_OBS_SECRET_KEY"), config.env("CHECKAM_OBS_REGION"))
