__version__ = "3.0.0"

__all__ = [
    "__version__",
    "ObfuscationStats",
    "obfuscate_source",
    "process_target",
    "decrypt_target",
]


def __getattr__(name: str):
    if name in ("ObfuscationStats", "obfuscate_source"):
        from .pipeline import ObfuscationStats, obfuscate_source
        return ObfuscationStats if name == "ObfuscationStats" else obfuscate_source
    if name in ("process_target", "decrypt_target"):
        from .packager import decrypt_target, process_target
        return process_target if name == "process_target" else decrypt_target
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
