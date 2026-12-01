import flet as ft

PAGE_NAMES = ("home", "recordings", "settings", "storage", "about")


def is_mobile_device(page: ft.Page) -> bool:
    width = page.width or getattr(page.window, "width", None) or 1024
    return width < 768


def setup_responsive_layout(page: ft.Page, app) -> bool:
    """Keep the mounted root stable when switching between phone and desktop."""
    mobile = is_mobile_device(page)
    if getattr(app, "_layout_is_mobile", None) == mobile:
        return False
    app._layout_is_mobile = mobile
    app.is_mobile = mobile
    app.left_navigation_menu.visible = not mobile
    app.left_navigation_menu.width = 0 if mobile else 192

    if mobile:
        language = app.language_manager.language.get("sidebar", {})

        async def navigate(event):
            await page.push_route("/" + PAGE_NAMES[event.control.selected_index])

        route = (page.route or "/home").strip("/")
        app.bottom_navigation = ft.NavigationBar(
            selected_index=PAGE_NAMES.index(route) if route in PAGE_NAMES else 0,
            destinations=[
                ft.NavigationBarDestination(icon=ft.Icons.HOME, label=language["home"]),
                ft.NavigationBarDestination(icon=ft.Icons.DASHBOARD_ROUNDED, label=language["recordings"]),
                ft.NavigationBarDestination(icon=ft.Icons.SETTINGS, label=language["settings"]),
                ft.NavigationBarDestination(icon=ft.Icons.DRIVE_FILE_MOVE, label=language["storage"]),
                ft.NavigationBarDestination(icon=ft.Icons.INFO, label=language["about"]),
            ],
            on_change=navigate,
        )
        app.complete_page.controls = [
            app.content_area,
            ft.SafeArea(
                app.bottom_navigation,
                avoid_intrusions_top=False,
                maintain_bottom_view_padding=True,
            ),
            app.dialog_area,
            app.snack_bar_area,
        ]
    else:
        app.complete_page.controls = [
            ft.Row(
                expand=True,
                spacing=0,
                controls=[
                    app.left_navigation_menu,
                    ft.VerticalDivider(width=1),
                    app.content_area,
                    app.dialog_area,
                    app.snack_bar_area,
                ],
            )
        ]
    return True
