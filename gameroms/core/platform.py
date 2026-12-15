from __future__ import annotations

from binaryninja import Architecture, Platform


def select_platform(preferred_name: str, fallback_arch: str) -> tuple[Architecture, Platform, bool]:
    """Select an installed named platform, falling back to an architecture's standalone platform."""
    try:
        plat = Platform[preferred_name]
        return plat.arch, plat, True
    except KeyError:
        arch = Architecture[fallback_arch]
        return arch, arch.standalone_platform, False


def select_arm_thumb_platforms(
    arm_platform_name: str,
    thumb_platform_name: str,
    fallback_arm_arches: list[str],
    fallback_thumb_arch: str = "thumb2",
) -> tuple[Architecture | None, Platform | None, Platform | None, bool]:
    """Select a paired ARM/Thumb platform if installed, else resolve standalone fallback architectures."""
    try:
        arm_plat = Platform[arm_platform_name]
        thumb_plat = Platform[thumb_platform_name]
        return arm_plat.arch, arm_plat, thumb_plat, True
    except KeyError:
        pass

    arm_arch = None
    for name in fallback_arm_arches:
        try:
            arm_arch = Architecture[name]
            break
        except KeyError:
            continue
    if arm_arch is None:
        return None, None, None, False

    thumb_plat = None
    try:
        thumb_plat = Architecture[fallback_thumb_arch].standalone_platform
    except KeyError:
        thumb_plat = None

    return arm_arch, arm_arch.standalone_platform, thumb_plat, False
