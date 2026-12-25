"""TimeVault: self-destructing local secret drops."""
from .store import Vault, VaultError, decrypt, encrypt

__version__ = "1.0.0"
__all__ = ["Vault", "VaultError", "encrypt", "decrypt", "__version__"]
