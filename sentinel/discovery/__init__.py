"""Scope control and bounded web asset discovery."""

from sentinel.discovery.crawler import BoundedCrawler, DiscoveryResult
from sentinel.discovery.scope_guard import ScopeDecision, ScopeGuard

__all__ = ["BoundedCrawler", "DiscoveryResult", "ScopeDecision", "ScopeGuard"]
