from __future__ import annotations

from enum import Enum


class BootstrapScheme(str, Enum):
    STAR = "star"
    RING = "ring"
    TREE = "tree"
    MULTI_SEED = "multi_seed"


def star(n: int, addresses: list[str], seed_count: int = 1) -> list[list[str]]:
    """Все узлы, кроме seed'ов, подключаются к первым seed_count."""
    seeds = addresses[:seed_count]
    plan: list[list[str]] = []
    for i in range(n):
        if i < seed_count:
            plan.append([])
        else:
            plan.append(list(seeds))
    return plan


def ring(n: int, addresses: list[str]) -> list[list[str]]:
    """Узел i подключается к (i-1) mod n. Схема bootstrap, не топология."""
    return [[addresses[(i - 1) % n]] for i in range(n)]


def tree(n: int, addresses: list[str], fanout: int = 2) -> list[list[str]]:
    """Дерево с ветвлением fanout: узел i подключается к ((i-1)//fanout)."""
    plan: list[list[str]] = []
    for i in range(n):
        if i == 0:
            plan.append([])
        else:
            plan.append([addresses[(i - 1) // fanout]])
    return plan


def multi_seed(
    n: int, addresses: list[str], seed_count: int = 3,
) -> list[list[str]]:
    """Первые seed_count узлов — семена; остальные подключаются к ним всем."""
    seeds = addresses[:seed_count]
    plan: list[list[str]] = []
    for i in range(n):
        if i < seed_count:
            plan.append([])
        else:
            plan.append(list(seeds))
    return plan


SCHEMES = {
    BootstrapScheme.STAR: star,
    BootstrapScheme.RING: ring,
    BootstrapScheme.TREE: tree,
    BootstrapScheme.MULTI_SEED: multi_seed,
}


def build_bootstrap_plan(
    scheme: BootstrapScheme, n: int, addresses: list[str],
) -> list[list[str]]:
    if len(addresses) != n:
        raise ValueError(f"expected {n} addresses, got {len(addresses)}")
    return SCHEMES[scheme](n, addresses)