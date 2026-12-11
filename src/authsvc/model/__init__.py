"""authsvc.model - stand configuration model and validation.

Public surface of the model package: frozen entities with the fixed constants
of the stand contract, the restricted JSON import entry point, validation
with stable field-pathed diagnostics, and the server-side runtime-state path
guard. Other packages extend the service next to this one; nothing here
performs I/O at import, reads environment variables, prints, starts services
or touches the network.
"""

from authsvc.model.entities import (
    BIND_HOST,
    CONTAINER_ENV_SCHEMA,
    DIGEST_PATTERN,
    FORBIDDEN_ENV_PREFIXES,
    IAM_IMAGE_REPOSITORY,
    IAM_VERSION_PATTERN,
    IMMUTABLE_ENVIRONMENT_FIELDS,
    PORT_SERVICE_NAMES,
    POSTGRES_IMAGE_REPOSITORY,
    REQUIRED_PORT_SERVICES,
    SECRET_REF_NAMES,
    SECRET_REF_PATTERN,
    SUBPROCESS_ENV_ALLOWLIST,
    AcceptedImagePin,
    AcceptedPins,
    ContainerEnvSpec,
    Environment,
    IAMConfig,
    PortBind,
    Project,
    SecretRef,
    StandConfig,
    assert_pinned_identity_matches,
)
from authsvc.model.paths import (
    ALLOWED_RUNTIME_FILESYSTEMS,
    RUNTIME_STATE_REJECTED_PREFIX,
    native_filesystem_type,
    resolve_allowed_path,
)
from authsvc.model.stand_config import (
    MAX_CONFIG_BYTES,
    MAX_CONFIG_DEPTH,
    parse_stand_config_json,
)
from authsvc.model.validation import (
    OPTIONAL_STAND_CONFIG_FIELDS,
    REQUIRED_STAND_CONFIG_FIELDS,
    ValidationCode,
    ValidationIssue,
    ValidationReport,
    validate_stand_config,
)

__all__ = [
    "ALLOWED_RUNTIME_FILESYSTEMS",
    "BIND_HOST",
    "CONTAINER_ENV_SCHEMA",
    "DIGEST_PATTERN",
    "FORBIDDEN_ENV_PREFIXES",
    "IAM_IMAGE_REPOSITORY",
    "IAM_VERSION_PATTERN",
    "IMMUTABLE_ENVIRONMENT_FIELDS",
    "MAX_CONFIG_BYTES",
    "MAX_CONFIG_DEPTH",
    "OPTIONAL_STAND_CONFIG_FIELDS",
    "PORT_SERVICE_NAMES",
    "POSTGRES_IMAGE_REPOSITORY",
    "REQUIRED_PORT_SERVICES",
    "REQUIRED_STAND_CONFIG_FIELDS",
    "RUNTIME_STATE_REJECTED_PREFIX",
    "SECRET_REF_NAMES",
    "SECRET_REF_PATTERN",
    "SUBPROCESS_ENV_ALLOWLIST",
    "AcceptedImagePin",
    "AcceptedPins",
    "ContainerEnvSpec",
    "Environment",
    "IAMConfig",
    "PortBind",
    "Project",
    "SecretRef",
    "StandConfig",
    "ValidationCode",
    "ValidationIssue",
    "ValidationReport",
    "assert_pinned_identity_matches",
    "native_filesystem_type",
    "parse_stand_config_json",
    "resolve_allowed_path",
    "validate_stand_config",
]
