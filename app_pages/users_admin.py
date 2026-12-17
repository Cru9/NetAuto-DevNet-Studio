"""Administracion profesional de usuarios, roles, permisos granulares y sesiones activas."""

from __future__ import annotations

from typing import Any

import pandas as pd
import streamlit as st

from auth_rbac import ROLE_LABELS, get_auth_context, require_permission
from ui_helpers import invalidate_operational_caches, render_mode_strip
from user_store import (
    ALL_PERMISSIONS,
    PERMISSIONS_CATALOG,
    ROLE_PRESET_PERMISSIONS,
    admin_reset_password,
    count_active_sessions,
    create_user,
    delete_user,
    generate_strong_password,
    list_users,
    revoke_all_user_sessions,
    unlock_user,
    update_user,
    validate_password_strength,
)

render_mode_strip()
require_permission("users:manage", "administrar usuarios, roles y permisos")
st.caption(
    "Gestiona cuentas locales en SQLite (`logs/users.db`) con hashes `bcrypt`, permisos "
    "granulares por funcionalidad, desbloqueo por fuerza bruta y revocación de sesiones."
)

auth_ctx = get_auth_context()
users = list_users()
active_sessions = count_active_sessions()


def _format_perm(perm_key: str) -> str:
    meta = PERMISSIONS_CATALOG.get(perm_key, {})
    return f"{meta.get('label', perm_key)} ({perm_key})"


@st.dialog("Gestionar usuario", position="right", width="medium")
def manage_user_drawer(target: dict[str, Any]) -> None:
    uid = target["id"]
    uname = target["username"]
    st.subheader(f"{target['full_name']} (`{uname}`)", icon=":material/person:")

    status_parts = [
        f"**Estado:** {'Activo' if target['is_active'] else 'Desactivado'}",
        f"**Bloqueo:** {'Bloqueado' if target['is_locked'] else 'Normal'}",
        f"**Fallos:** {target['failed_attempts']}",
        f"**Último acceso:** {(target['last_login_at'] or 'Nunca')[:19]}",
    ]
    st.caption(" · ".join(status_parts))

    # Acciones rapidas de seguridad
    with st.container(horizontal=True):
        if target["is_locked"] and st.button(
            "Desbloquear cuenta",
            icon=":material/lock_open:",
            key=f"drawer_unlock_{uid}",
        ):
            unlock_user(uid, actor=auth_ctx.actor_id)
            invalidate_operational_caches()
            st.toast(f"Cuenta '{uname}' desbloqueada.", icon=":material/check_circle:")
            st.rerun()

        if st.button(
            "Revocar sesiones",
            icon=":material/logout:",
            key=f"drawer_revoke_{uid}",
        ):
            revoked = revoke_all_user_sessions(uid, actor=auth_ctx.actor_id)
            invalidate_operational_caches()
            st.toast(f"Se revocaron {revoked} sesión(es) de '{uname}'.", icon=":material/check_circle:")
            st.rerun()

    # Editar perfil, rol y permisos granulares
    st.markdown("**Perfil, rol y permisos granulares**")
    role_options = ["viewer", "operator", "admin", "custom"]
    current_role_idx = role_options.index(target["role"]) if target["role"] in role_options else 0
    selected_role = st.selectbox(
        "Perfil de rol",
        options=role_options,
        index=current_role_idx,
        format_func=lambda r: ROLE_LABELS.get(r, r),
        key=f"edit_role_{uid}",
    )

    if selected_role != "custom" and st.button(
        f"Aplicar plantilla de permisos de {ROLE_LABELS[selected_role]}",
        icon=":material/verified_user:",
        key=f"apply_preset_{uid}",
    ):
        st.session_state[f"edit_perms_{uid}"] = list(ROLE_PRESET_PERMISSIONS[selected_role])

    if f"edit_perms_{uid}" not in st.session_state:
        st.session_state[f"edit_perms_{uid}"] = list(target["permissions"])

    with st.form(f"edit_user_form_{uid}"):
        edit_name = st.text_input("Nombre completo", value=target["full_name"], max_chars=80)
        edit_email = st.text_input("Correo electrónico", value=target["email"], max_chars=120)
        edit_active = st.checkbox("Cuenta activa", value=target["is_active"])
        edit_perms = st.multiselect(
            "Permisos asignados",
            options=list(ALL_PERMISSIONS),
            default=st.session_state[f"edit_perms_{uid}"],
            format_func=_format_perm,
        )
        saved = st.form_submit_button(
            "Guardar cambios",
            type="primary",
            icon=":material/save:",
            width="stretch",
        )
        if saved:
            try:
                # Si los permisos difieren del preset elegido, marcar como custom automaticamente
                effective_role = selected_role
                if selected_role != "custom" and set(edit_perms) != set(
                    ROLE_PRESET_PERMISSIONS[selected_role]
                ):
                    effective_role = "custom"
                update_user(
                    uid,
                    full_name=edit_name,
                    email=edit_email,
                    role=effective_role,
                    permissions=edit_perms,
                    is_active=edit_active,
                    actor=auth_ctx.actor_id,
                )
                st.session_state.pop(f"edit_perms_{uid}", None)
                invalidate_operational_caches()
                st.toast(f"Usuario '{uname}' actualizado.", icon=":material/check_circle:")
                st.rerun()
            except ValueError as err:
                st.error(str(err), title="Error al actualizar", icon=":material/error:")

    # Restablecimiento de contrasena
    with st.container(border=True):
        st.markdown("**Restablecer contraseña**")
        if st.button(
            "Generar contraseña temporal segura",
            icon=":material/key:",
            key=f"gen_reset_pw_{uid}",
        ):
            st.session_state[f"reset_pw_suggestion_{uid}"] = generate_strong_password(14)

        suggested = st.session_state.get(f"reset_pw_suggestion_{uid}", "")
        if suggested:
            st.code(suggested, language="text")
            st.caption("Copia esta contraseña y entrégala al usuario por un canal seguro.")

        with st.form(f"reset_pw_form_{uid}"):
            new_pw = st.text_input(
                "Nueva contraseña temporal",
                value=suggested,
                type="password",
            )
            req_change = st.checkbox("Exigir cambio en el próximo inicio de sesión", value=True)
            do_reset = st.form_submit_button(
                "Restablecer y cerrar sesiones previas",
                icon=":material/lock_reset:",
                width="stretch",
            )
            if do_reset:
                try:
                    admin_reset_password(
                        uid,
                        new_pw,
                        require_change=req_change,
                        actor=auth_ctx.actor_id,
                    )
                    st.session_state.pop(f"reset_pw_suggestion_{uid}", None)
                    invalidate_operational_caches()
                    st.toast(
                        f"Contraseña restablecida para '{uname}'.",
                        icon=":material/check_circle:",
                    )
                    st.rerun()
                except ValueError as err:
                    st.error(str(err), icon=":material/error:")

    # Zona de eliminacion
    with st.container(border=True):
        st.markdown("**Eliminar usuario**")
        confirm_del = st.checkbox(
            f"Confirmo eliminar permanentemente a '{uname}'",
            key=f"confirm_del_user_{uid}",
        )
        if st.button(
            "Eliminar cuenta",
            icon=":material/delete:",
            disabled=not confirm_del,
            width="stretch",
            key=f"exec_del_user_{uid}",
        ):
            try:
                delete_user(uid, actor_user_id=auth_ctx.user_id, actor=auth_ctx.actor_id)
                invalidate_operational_caches()
                st.toast(f"Usuario '{uname}' eliminado.", icon=":material/check_circle:")
                st.rerun()
            except ValueError as err:
                st.error(str(err), title="Operación bloqueada", icon=":material/error:")


# 1. KPIs del modulo de usuarios
active_count = sum(1 for u in users if u["is_active"])
locked_or_disabled = sum(1 for u in users if (not u["is_active"]) or u["is_locked"])
admin_count = sum(
    1 for u in users if u["is_active"] and (u["role"] == "admin" or "users:manage" in u["permissions"])
)

with st.grid(4):
    st.metric("Total de usuarios", len(users), border=True, height="stretch")
    st.metric("Cuentas activas", active_count, border=True, height="stretch")
    st.metric("Administradores", admin_count, border=True, height="stretch")
    st.metric(
        "Sesiones activas",
        active_sessions,
        delta=f"{locked_or_disabled} bloq./inactivos",
        delta_color="off",
        border=True,
        height="stretch",
    )

# 2. Tabla de usuarios registrados
st.subheader(f"Cuentas registradas ({len(users)})", icon=":material/group:")
if users:
    rows = [
        {
            "Usuario": u["username"],
            "Nombre": u["full_name"],
            "Correo": u["email"],
            "Rol": ROLE_LABELS.get(u["role"], u["role"]),
            "Permisos": len(u["permissions"]),
            "Activo": u["is_active"],
            "Bloqueado": u["is_locked"],
            "Último acceso": (u["last_login_at"] or "Nunca")[:19],
            "Gestionar": ":material/edit: Gestionar",
        }
        for u in users
    ]
    st.dataframe(
        pd.DataFrame(rows),
        hide_index=True,
        key="users_admin_table",
        alt="Listado de usuarios locales con rol, cantidad de permisos, estado y último acceso.",
        column_config={
            "Usuario": st.column_config.TextColumn("Usuario", pinned=True),
            "Permisos": st.column_config.NumberColumn("Permisos", format="%d"),
            "Activo": st.column_config.CheckboxColumn("Activo"),
            "Bloqueado": st.column_config.CheckboxColumn("Bloqueado"),
            "Gestionar": st.column_config.ButtonColumn(
                "Acción",
                key="users_row_manage",
                type="secondary",
            ),
        },
    )

    clicked = st.session_state.get("users_row_manage")
    if clicked is not None:
        idx = int(clicked["row"])
        if 0 <= idx < len(users):
            manage_user_drawer(users[idx])
else:
    st.info("No hay cuentas locales registradas en `logs/users.db`.", icon=":material/info:")

# 3. Formulario para crear nuevos usuarios con plantilla de rol + permisos granulares
create_exp = st.expander(
    "Crear nuevo usuario y asignar permisos",
    expanded=False,
    icon=":material/person_add:",
    on_change="rerun",
)
if create_exp.open:
    with create_exp:
        col_r, col_gen = st.columns([2, 1], vertical_alignment="bottom")
        new_role = col_r.selectbox(
            "Plantilla inicial de rol",
            options=["viewer", "operator", "admin", "custom"],
            format_func=lambda r: ROLE_LABELS.get(r, r),
            key="create_user_role_preset",
        )
        if col_gen.button(
            "Generar contraseña segura",
            icon=":material/key:",
            width="stretch",
            key="create_user_gen_pw",
        ):
            st.session_state["create_user_generated_pw"] = generate_strong_password(16)

        generated_pw = st.session_state.get("create_user_generated_pw", "")
        if generated_pw:
            st.code(generated_pw, language="text")
            st.caption("Contraseña temporal generada (cópiala antes de enviar el formulario).")

        preset_perms = list(
            ROLE_PRESET_PERMISSIONS.get(new_role, ROLE_PRESET_PERMISSIONS["viewer"])
        )

        with st.form("create_user_form", clear_on_submit=True):
            c1, c2 = st.columns(2)
            new_username = c1.text_input(
                "Nombre de usuario",
                placeholder="ej. juan.noc",
                max_chars=32,
            )
            new_fullname = c2.text_input(
                "Nombre completo",
                placeholder="ej. Juan Pérez",
                max_chars=80,
            )
            new_email = c1.text_input(
                "Correo electrónico",
                placeholder="juan.perez@tu-empresa.com",
                max_chars=120,
            )
            new_password = c2.text_input(
                "Contraseña inicial",
                value=generated_pw,
                type="password",
                help="Mínimo 10 caracteres, mayúscula, minúscula, dígito y símbolo.",
            )
            selected_perms = st.multiselect(
                "Permisos granulares asignados",
                options=list(ALL_PERMISSIONS),
                default=preset_perms,
                format_func=_format_perm,
                help="Puedes ajustar permisos individuales; si difieren de la plantilla, el rol se guardará como Personalizado.",
            )
            must_change = st.checkbox(
                "Exigir cambio de contraseña en el primer inicio de sesión (recomendado)",
                value=True,
            )
            submitted = st.form_submit_button(
                "Crear usuario",
                type="primary",
                icon=":material/person_add:",
            )
            if submitted:
                pw_errs = validate_password_strength(new_password)
                if pw_errs:
                    st.error(" ".join(pw_errs), title="Contraseña débil", icon=":material/error:")
                else:
                    try:
                        effective_role = new_role
                        if new_role != "custom" and set(selected_perms) != set(
                            ROLE_PRESET_PERMISSIONS[new_role]
                        ):
                            effective_role = "custom"
                        created = create_user(
                            username=new_username,
                            full_name=new_fullname,
                            email=new_email,
                            password=new_password,
                            role=effective_role,
                            permissions=selected_perms,
                            must_change_password=must_change,
                            created_by=auth_ctx.actor_id,
                        )
                        st.session_state.pop("create_user_generated_pw", None)
                        invalidate_operational_caches()
                        st.toast(
                            f"Usuario '{created['username']}' creado con {len(created['permissions'])} permiso(s).",
                            icon=":material/check_circle:",
                        )
                        st.rerun()
                    except ValueError as err:
                        st.error(str(err), title="Error al crear usuario", icon=":material/error:")

# 4. Catalogo de referencia de permisos
cat_exp = st.expander("Catálogo de permisos disponibles", icon=":material/info:", on_change="rerun")
if cat_exp.open:
    with cat_exp:
        cat_rows = [
            {
                "Permiso": key,
                "Categoría": meta["category"],
                "Nombre": meta["label"],
                "Descripción": meta["description"],
                "Viewer": key in ROLE_PRESET_PERMISSIONS["viewer"],
                "Operador": key in ROLE_PRESET_PERMISSIONS["operator"],
                "Admin": key in ROLE_PRESET_PERMISSIONS["admin"],
            }
            for key, meta in PERMISSIONS_CATALOG.items()
        ]
        st.dataframe(
            pd.DataFrame(cat_rows),
            hide_index=True,
            key="permissions_catalog_table",
            alt="Catálogo de los 16 permisos granulares del sistema y qué roles predefinidos los incluyen.",
            column_config={
                "Viewer": st.column_config.CheckboxColumn("Viewer"),
                "Operador": st.column_config.CheckboxColumn("Operador"),
                "Admin": st.column_config.CheckboxColumn("Admin"),
            },
        )
