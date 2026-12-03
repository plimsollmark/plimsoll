"""A Python client for plimsolld, the plimsoll sandbox daemon.

    from plimsoll_client import Client

    c = Client("http://127.0.0.1:8080", token="...")
    r = c.run_javascript("console.log(6*7)", minimum_isolation="container")
    print(r.stdout_text, r.isolation, r.record.sha256)

One dependency, h11, which reads the daemon's answers and is loaded at the first
call. Every answered run's record is recomputed and checked, the
isolation floor is sent and the answer's tier checked against it, a session's
chain of records is followed call by call, and refusals come back as typed errors
that say whether anything ran. See README.md beside this package.
"""

from ._tables import RECORD_VERSION
from ._transport import MAX_RESPONSE_BYTES, CancelHandle
from ._version import __version__
from .aio import AsyncClient, AsyncSession
from .checkpoint import (
    CheckpointConflictError,
    CheckpointStore,
    CheckpointStoreError,
    CheckpointUnavailableError,
    MemoryCheckpointStore,
    SessionCheckpoint,
    StoredCheckpoint,
)
from .client import PROTOCOL, Client, Session
from .workspace import ExecOutcome, Workspace, WorkspaceCallError, WorkspaceChangedError, WorkspacePathError, WorkspaceTooLargeError
from .errors import (
    AnswerNotBoundError,
    AtCapacityError,
    ChainError,
    CheckpointMismatchError,
    DataLossError,
    DisabledError,
    HeadMismatchError,
    InsecureHTTPError,
    InsufficientIsolationError,
    InvalidBaseURLError,
    InvalidOptionError,
    InvalidRequestError,
    IsolationEvidenceMismatchError,
    MalformedResponseError,
    NoRecordError,
    PlimsollError,
    ProtocolMismatchError,
    RecordMismatchError,
    RecordVersionError,
    RecoveringError,
    RequestCanceledError,
    RequestTimeoutError,
    ResponseTooLargeError,
    ResultKindMismatchError,
    SessionEndedError,
    SoftwareEvidenceMismatchError,
    SoftwareMismatchError,
    StaleOwnerError,
    TransportError,
    UnsupportedError,
    RETRY_REASONS,
    retry_on,
)
from . import files
from .files import FilesResult
from .types import (
    CellResult,
    AdviceFinding,
    Artifact,
    Info,
    JavaScriptResult,
    LostCall,
    ModuleResult,
    ModuleRun,
    PayloadEnvironment,
    ProjectResult,
    Resources,
    RunEvidence,
    RunRecord,
    SessionEnded,
    SessionSummary,
    SoftwareRule,
    StepResult,
    meets,
)

__all__ = [
    "CellResult",
    "files",
    "FilesResult",
    "__version__",
    "PROTOCOL",
    "RECORD_VERSION",
    "MAX_RESPONSE_BYTES",
    "Client",
    "Session",
    "Workspace",
    "ExecOutcome",
    "WorkspaceChangedError",
    "WorkspacePathError",
    "WorkspaceCallError",
    "WorkspaceTooLargeError",
    "AsyncClient",
    "AsyncSession",
    "SessionCheckpoint",
    "StoredCheckpoint",
    "CheckpointStore",
    "MemoryCheckpointStore",
    "CheckpointStoreError",
    "CheckpointConflictError",
    "CheckpointUnavailableError",
    "CancelHandle",
    "SoftwareRule",
    "meets",
    "Info",
    "PayloadEnvironment",
    "Resources",
    "RunEvidence",
    "RunRecord",
    "AdviceFinding",
    "JavaScriptResult",
    "ProjectResult",
    "StepResult",
    "Artifact",
    "ModuleResult",
    "ModuleRun",
    "SessionEnded",
    "SessionSummary",
    "LostCall",
    "PlimsollError",
    "InvalidBaseURLError",
    "InvalidOptionError",
    "InsecureHTTPError",
    "InvalidRequestError",
    "InsufficientIsolationError",
    "SoftwareMismatchError",
    "DisabledError",
    "UnsupportedError",
    "ProtocolMismatchError",
    "AtCapacityError",
    "SessionEndedError",
    "StaleOwnerError",
    "CheckpointMismatchError",
    "HeadMismatchError",
    "RecoveringError",
    "RequestCanceledError",
    "TransportError",
    "RequestTimeoutError",
    "ResponseTooLargeError",
    "MalformedResponseError",
    "DataLossError",
    "AnswerNotBoundError",
    "RecordMismatchError",
    "NoRecordError",
    "RecordVersionError",
    "ChainError",
    "IsolationEvidenceMismatchError",
    "SoftwareEvidenceMismatchError",
    "ResultKindMismatchError",
    "RETRY_REASONS",
    "retry_on",
]
