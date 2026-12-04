"""ForgeSwarm: an MCP server for multi-agent software engineering workflows."""

from .server import create_server

__version__ = "0.5.1"
__all__ = ["create_server", "__version__"]
