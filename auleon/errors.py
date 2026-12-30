"""AuLEØN project exceptions."""


class AuleonError(Exception):
    """Base of all the project's errors."""


class ValidationError(AuleonError):
    """Data (transaction, block, message) violates the protocol rules."""


class StorageError(AuleonError):
    """Failure or corruption in local persistence."""


class WalletError(AuleonError):
    """Wallet error (wrong password, invalid keystore...)."""


class InsufficientFunds(WalletError):
    """Insufficient funds to build the transaction."""


class NetworkError(AuleonError):
    """Invalid network selection, genesis verification failure or incompatible network."""


class GenesisMismatchError(NetworkError):
    """The genesis offered does not match the network the datadir belongs to."""


class GenesisUpdateRequired(NetworkError):
    """The bundled genesis of an existing network changed; refusing to replace it silently."""
