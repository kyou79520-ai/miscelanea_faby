import os
from flask import Flask, render_template, request, redirect, url_for, session, flash
from database import get_connection
from datetime import datetime, timedelta
from functools import wraps
from werkzeug.utils import secure_filename

app = Flask(__name__)
app.secret_key = "miscelanea_faby_secret_key"

# Configuración para subir imágenes de productos
UPLOAD_FOLDER = os.path.join('static', 'img')
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

# ==========================================
# CANDADO DE SEGURIDAD (LOGIN)
# ==========================================
def login_requerido(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if "usuario" not in session:
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return decorated_function


def admin_requerido(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if "usuario" not in session:
            return redirect(url_for("login"))

        if session.get("rol") != "admin":
            flash("No tienes permiso para acceder a esta sección.")
            return redirect(url_for("inicio"))

        return f(*args, **kwargs)
    return decorated_function

# ==========================================
# BASE DE DATOS DE USUARIOS Y SEGURIDAD
# ==========================================
usuarios_db = {
    "admin": "1234"
}

PALABRA_SECRETA = "Faby2026"
intentos_login = {}
MAX_INTENTOS = 3
TIEMPO_BASE_BLOQUEO = 30

# ==========================================
# LOGIN / LOGOUT / RECUPERAR
# ==========================================
@app.route("/login", methods=["GET", "POST"])
def login():
    error = None

    if request.method == "POST":
        usuario = request.form["usuario"].strip().lower()
        password = request.form["password"].strip()

        if "fallos_login" not in session:
            session["fallos_login"] = 0

        if "bloqueado_hasta" not in session:
            session["bloqueado_hasta"] = None

        if "tiempo_penalizacion" not in session:
            session["tiempo_penalizacion"] = TIEMPO_BASE_BLOQUEO

        if session["bloqueado_hasta"]:
            bloqueado_hasta = datetime.fromisoformat(session["bloqueado_hasta"])
            if datetime.now() < bloqueado_hasta:
                tiempo_restante = int((bloqueado_hasta - datetime.now()).total_seconds())
                error = f"🔒 Demasiados intentos fallidos. Intenta de nuevo en {tiempo_restante} segundos."
                return render_template("login.html", error=error)
            else:
                session["bloqueado_hasta"] = None

        try:
            conn = get_connection()
            cursor = conn.cursor()

            cursor.execute("""
                SELECT id_usuario, nombre, usuario, rol
                FROM usuarios
                WHERE usuario = %s
                  AND contrasena = %s
                  AND activo = 1
                LIMIT 1
            """, (usuario, password))

            usuario_db = cursor.fetchone()

            cursor.close()
            conn.close()

        except Exception as e:
            error = f"Error al validar usuario: {e}"
            return render_template("login.html", error=error)

        if usuario_db:
            session["id_usuario"] = usuario_db[0]
            session["nombre_usuario"] = usuario_db[1]
            session["usuario"] = usuario_db[2]
            session["rol"] = usuario_db[3]

            session["fallos_login"] = 0
            session["bloqueado_hasta"] = None
            session["tiempo_penalizacion"] = TIEMPO_BASE_BLOQUEO

            return redirect(url_for("inicio"))
        else:
            session["fallos_login"] += 1

            if session["fallos_login"] >= MAX_INTENTOS:
                tiempo_castigo = session["tiempo_penalizacion"]
                bloqueado_hasta = datetime.now() + timedelta(seconds=tiempo_castigo)

                session["bloqueado_hasta"] = bloqueado_hasta.isoformat()
                session["tiempo_penalizacion"] *= 2
                session["fallos_login"] = 0

                error = f"🚫 Cuenta bloqueada temporalmente. Intenta de nuevo en {tiempo_castigo} segundos."
            else:
                intentos_restantes = MAX_INTENTOS - session["fallos_login"]
                error = f"⚠️ Usuario o contraseña incorrectos. Te quedan {intentos_restantes} intentos."

    return render_template("login.html", error=error)

@app.route("/logout")
def logout():
    session.pop("id_usuario", None)
    session.pop("nombre_usuario", None)
    session.pop("usuario", None)
    session.pop("rol", None)
    session.pop("fallos_login", None)
    session.pop("bloqueado_hasta", None)
    session.pop("tiempo_penalizacion", None)
    return redirect(url_for("login"))

@app.route("/recuperar_password", methods=["GET", "POST"])
def recuperar_password():
    error = None

    if request.method == "POST":
        usuario = request.form["usuario"].strip().lower()
        palabra_secreta = request.form["palabra_secreta"].strip()
        nueva_password = request.form["nueva_password"].strip()

        if palabra_secreta != PALABRA_SECRETA:
            error = "Usuario o Palabra Secreta incorrectos."
            return render_template("recuperar_password.html", error=error)

        try:
            conn = get_connection()
            cursor = conn.cursor()

            cursor.execute("""
                SELECT id_usuario
                FROM usuarios
                WHERE usuario = %s
                  AND activo = 1
                LIMIT 1
            """, (usuario,))
            usuario_db = cursor.fetchone()

            if not usuario_db:
                cursor.close()
                conn.close()
                error = "Usuario no encontrado o inactivo."
                return render_template("recuperar_password.html", error=error)

            cursor.execute("""
                UPDATE usuarios
                SET contrasena = %s
                WHERE usuario = %s
            """, (nueva_password, usuario))

            conn.commit()
            cursor.close()
            conn.close()

            flash("✅ Contraseña actualizada correctamente. Ya puedes iniciar sesión.")
            return redirect(url_for("login"))

        except Exception as e:
            error = f"Error al recuperar contraseña: {e}"

    return render_template("recuperar_password.html", error=error)

# ==========================================
# FUNCIONES AUXILIARES (CARRITO)
# ==========================================
def obtener_carrito():
    if "carrito" not in session:
        session["carrito"] = {}
    return session["carrito"]

def limpiar_mensaje():
    return session.pop("mensaje", None)

def obtener_productos_carrito():
    carrito = obtener_carrito()
    if not carrito:
        return [], 0.0

    conn = get_connection()
    cursor = conn.cursor()

    ids = list(carrito.keys())
    placeholders = ",".join(["%s"] * len(ids))

    cursor.execute(f"""
        SELECT
            p.id_producto, p.codigo_barras, p.nombre, p.precio_venta,
            COALESCE(vs.stock_actual, 0) AS stock_actual, p.imagen
        FROM productos p
        LEFT JOIN vw_stock_productos vs ON p.id_producto = vs.id_producto
        WHERE p.id_producto IN ({placeholders}) AND p.activo = 1
    """, ids)

    productos_db = cursor.fetchall()
    cursor.close()
    conn.close()

    detalle = []
    total = 0.0
    mapa = {}

    for p in productos_db:
        mapa[str(p[0])] = p

    # Detectar y limpiar items inválidos (producto eliminado/inactivo)
    invalidos = [id_p for id_p in carrito.keys() if id_p not in mapa]
    if invalidos:
        for id_p in invalidos:
            carrito.pop(id_p, None)
        session["carrito"] = carrito
        session["mensaje"] = (
            "Se quitaron del carrito productos que ya no están disponibles."
        )

    for id_producto, cantidad in carrito.items():
        if id_producto in mapa:
            p = mapa[id_producto]
            subtotal = float(p[3]) * float(cantidad)
            total += subtotal

            detalle.append({
                "id_producto": p[0],
                "codigo_barras": p[1],
                "nombre": p[2],
                "precio_venta": float(p[3]),
                "stock_actual": float(p[4]),
                "cantidad": float(cantidad),
                "subtotal": subtotal,
                "imagen": p[5]
            })

    return detalle, total

# ==========================================
# RUTAS PRINCIPALES
# ==========================================
@app.route("/")
@login_requerido
def inicio():
    try:
        conn = get_connection()
        cursor = conn.cursor()

        # Ventas completadas del día
        cursor.execute("""
            SELECT COUNT(*), COALESCE(SUM(total), 0)
            FROM ventas
            WHERE DATE(fecha_hora) = CURDATE()
              AND estado = 'completada'
        """)
        ventas_hoy, total_hoy = cursor.fetchone()

        # Productos activos
        cursor.execute("""
            SELECT COUNT(*)
            FROM productos
            WHERE activo = 1
        """)
        productos_activos = cursor.fetchone()[0]

        # Productos con stock bajo
        cursor.execute("""
            SELECT COUNT(*)
            FROM productos p
            LEFT JOIN vw_stock_productos vs ON p.id_producto = vs.id_producto
            WHERE p.activo = 1
              AND COALESCE(vs.stock_actual, 0) <= p.stock_minimo
        """)
        stock_bajo = cursor.fetchone()[0]

        # Últimas ventas
        cursor.execute("""
            SELECT folio, total, estado, fecha_hora
            FROM ventas
            ORDER BY fecha_hora DESC
            LIMIT 5
        """)
        ultimas_ventas = cursor.fetchall()

        cursor.close()
        conn.close()

        return render_template(
            "inicio.html",
            ventas_hoy=ventas_hoy,
            total_hoy=total_hoy,
            productos_activos=productos_activos,
            stock_bajo=stock_bajo,
            ultimas_ventas=ultimas_ventas
        )

    except Exception as e:
        flash(f"Error al cargar el panel de control: {e}")
        return render_template(
            "inicio.html",
            ventas_hoy=0,
            total_hoy=0,
            productos_activos=0,
            stock_bajo=0,
            ultimas_ventas=[]
        )

# ==========================================
# POS
# ==========================================
@app.route("/pos")
@login_requerido
def pos():
    try:
        buscar = request.args.get("buscar", "").strip()
        conn = get_connection()
        cursor = conn.cursor()

        if buscar:
            cursor.execute(
                "SELECT id_producto FROM productos WHERE codigo_barras = %s AND activo = 1 LIMIT 1",
                (buscar,)
            )
            producto_exacto = cursor.fetchone()

            if producto_exacto:
                cursor.close()
                conn.close()
                ok, mensaje = _modificar_carrito(producto_exacto[0], delta=1)
                session["mensaje"] = mensaje
                return redirect(url_for('pos'))

            cursor.execute("""
                SELECT p.id_producto, p.codigo_barras, p.nombre, p.descripcion, p.precio_venta,
                       COALESCE(vs.stock_actual, 0) AS stock_actual, p.imagen
                FROM productos p
                LEFT JOIN vw_stock_productos vs ON p.id_producto = vs.id_producto
                WHERE p.activo = 1 AND (p.nombre LIKE %s OR p.codigo_barras LIKE %s)
                ORDER BY p.nombre
            """, (f"%{buscar}%", f"%{buscar}%"))
        else:
            cursor.execute("""
                SELECT p.id_producto, p.codigo_barras, p.nombre, p.descripcion, p.precio_venta,
                       COALESCE(vs.stock_actual, 0) AS stock_actual, p.imagen
                FROM productos p
                LEFT JOIN vw_stock_productos vs ON p.id_producto = vs.id_producto
                WHERE p.activo = 1
                ORDER BY p.nombre
            """)

        productos = cursor.fetchall()
        cursor.close()
        conn.close()

        carrito_detalle, total = obtener_productos_carrito()
        mensaje = limpiar_mensaje()

        return render_template(
            "pos.html",
            productos=productos,
            buscar=buscar,
            carrito=carrito_detalle,
            total=total,
            mensaje=mensaje
        )
    except Exception as e:
        return f"Error al cargar POS: {e}"

def _modificar_carrito(id_producto, delta=None, nueva_cantidad=None):
    """
    Modifica el carrito validando stock.
    - delta: suma/resta unidades (puede ser negativo).
    - nueva_cantidad: fija una cantidad exacta (0 = quitar).
    Devuelve (ok, mensaje).
    """
    conn = get_connection()
    cursor = conn.cursor()
    try:
        cursor.execute("""
            SELECT p.id_producto, p.nombre, COALESCE(vs.stock_actual, 0) AS stock_actual
            FROM productos p
            LEFT JOIN vw_stock_productos vs ON p.id_producto = vs.id_producto
            WHERE p.id_producto = %s AND p.activo = 1
        """, (id_producto,))
        producto = cursor.fetchone()
    finally:
        cursor.close()
        conn.close()

    if not producto:
        return False, "Producto no encontrado o inactivo."

    nombre = producto[1]
    stock_actual = float(producto[2])

    carrito = obtener_carrito()
    id_str = str(id_producto)
    cantidad_actual = float(carrito.get(id_str, 0))

    if nueva_cantidad is not None:
        objetivo = float(nueva_cantidad)
    else:
        objetivo = cantidad_actual + float(delta or 0)

    if objetivo < 0:
        objetivo = 0

    if objetivo > stock_actual:
        return False, f"No hay suficiente stock para {nombre} (disponible: {int(stock_actual)})."

    if objetivo == 0:
        carrito.pop(id_str, None)
        session["carrito"] = carrito
        return True, f"Se quitó {nombre} del carrito."

    carrito[id_str] = objetivo
    session["carrito"] = carrito
    return True, f"Carrito actualizado: {nombre} x {int(objetivo)} pz."


@app.route("/agregar_al_carrito/<int:id_producto>", methods=["POST"])
@login_requerido
def agregar_al_carrito(id_producto):
    try:
        cantidad = request.form.get("cantidad", "1").strip()
        try:
            cantidad_add = int(cantidad)
        except ValueError:
            cantidad_add = 1
        if cantidad_add <= 0:
            cantidad_add = 1

        ok, mensaje = _modificar_carrito(id_producto, delta=cantidad_add)
        session["mensaje"] = mensaje
        return redirect(url_for("pos"))
    except Exception as e:
        session["mensaje"] = f"Error al agregar al carrito: {e}"
        return redirect(url_for("pos"))


@app.route("/aumentar_carrito/<int:id_producto>", methods=["POST"])
@login_requerido
def aumentar_carrito(id_producto):
    try:
        ok, mensaje = _modificar_carrito(id_producto, delta=1)
        session["mensaje"] = mensaje
    except Exception as e:
        session["mensaje"] = f"Error: {e}"
    return redirect(url_for("pos"))


@app.route("/disminuir_carrito/<int:id_producto>", methods=["POST"])
@login_requerido
def disminuir_carrito(id_producto):
    try:
        ok, mensaje = _modificar_carrito(id_producto, delta=-1)
        session["mensaje"] = mensaje
    except Exception as e:
        session["mensaje"] = f"Error: {e}"
    return redirect(url_for("pos"))


@app.route("/actualizar_carrito/<int:id_producto>", methods=["POST"])
@login_requerido
def actualizar_carrito(id_producto):
    try:
        cantidad = request.form.get("cantidad", "0").strip()
        try:
            cantidad_valor = int(cantidad)
        except ValueError:
            session["mensaje"] = "La cantidad debe ser un número entero."
            return redirect(url_for("pos"))
        ok, mensaje = _modificar_carrito(id_producto, nueva_cantidad=cantidad_valor)
        session["mensaje"] = mensaje
    except Exception as e:
        session["mensaje"] = f"Error: {e}"
    return redirect(url_for("pos"))


@app.route("/quitar_del_carrito/<int:id_producto>", methods=["POST"])
@login_requerido
def quitar_del_carrito(id_producto):
    carrito = obtener_carrito()
    id_str = str(id_producto)

    if id_str in carrito:
        del carrito[id_str]
        session["carrito"] = carrito
        session["mensaje"] = "Producto quitado del carrito."

    return redirect(url_for("pos"))

@app.route("/vaciar_carrito", methods=["POST"])
@login_requerido
def vaciar_carrito():
    session["carrito"] = {}
    session["mensaje"] = "Carrito vaciado."
    return redirect(url_for("pos"))

@app.route("/finalizar_venta", methods=["POST"])
@login_requerido
def finalizar_venta():
    carrito_detalle, total = obtener_productos_carrito()

    if not carrito_detalle:
        session["mensaje"] = "El carrito está vacío."
        return redirect(url_for("pos"))

    id_usuario = session.get("id_usuario")
    if not id_usuario:
        session["mensaje"] = "No se encontró el usuario de la sesión. Inicia sesión nuevamente."
        return redirect(url_for("login"))

    efectivo_recibido = request.form.get("efectivo_recibido", "").strip()
    try:
        efectivo_valor = float(efectivo_recibido)
    except ValueError:
        session["mensaje"] = "El efectivo recibido debe ser un número válido."
        return redirect(url_for("pos"))

    if efectivo_valor <= 0:
        session["mensaje"] = "El efectivo recibido debe ser mayor a cero."
        return redirect(url_for("pos"))

    total_f = float(total)
    if efectivo_valor + 1e-6 < total_f:
        session["mensaje"] = "El efectivo recibido no alcanza para pagar la venta."
        return redirect(url_for("pos"))

    cambio = round(efectivo_valor - total_f, 2)

    conn = None
    cursor = None
    try:
        conn = get_connection()
        cursor = conn.cursor()

        cursor.execute("SELECT id_metodo_pago FROM metodos_pago WHERE nombre = 'Efectivo' LIMIT 1")
        metodo = cursor.fetchone()
        if not metodo:
            session["mensaje"] = "No existe el método de pago 'Efectivo'."
            return redirect(url_for("pos"))
        id_metodo_pago = metodo[0]

        cursor.execute("SELECT id_tipo_movimiento FROM tipos_movimiento WHERE nombre = 'Venta' LIMIT 1")
        tipo_mov = cursor.fetchone()
        if not tipo_mov:
            session["mensaje"] = "No existe el tipo de movimiento 'Venta'."
            return redirect(url_for("pos"))
        id_tipo_movimiento = tipo_mov[0]

        # Re-chequeo de stock DENTRO de la transacción para evitar race conditions
        # (otro cajero pudo haber agotado el inventario entre la carga del POS y el cobro)
        for item in carrito_detalle:
            cursor.execute("""
                SELECT COALESCE(stock_actual, 0)
                FROM vw_stock_productos
                WHERE id_producto = %s
            """, (item["id_producto"],))
            row = cursor.fetchone()
            stock_real = float(row[0]) if row else 0.0
            if float(item["cantidad"]) > stock_real:
                conn.rollback()
                session["mensaje"] = (
                    f"Stock insuficiente para {item['nombre']} "
                    f"(disponible: {int(stock_real)}, solicitado: {int(item['cantidad'])})."
                )
                return redirect(url_for("pos"))

        folio = "V" + datetime.now().strftime("%Y%m%d%H%M%S")

        cursor.execute("""
            INSERT INTO ventas (
                id_usuario, folio, fecha_hora, total,
                id_metodo_pago, efectivo_recibido, cambio, observaciones
            )
            VALUES (%s, %s, NOW(), %s, %s, %s, %s, %s)
        """, (
            id_usuario, folio, total_f, id_metodo_pago,
            efectivo_valor, cambio, "Venta desde POS"
        ))

        id_venta = cursor.lastrowid

        for item in carrito_detalle:
            subtotal = float(item["cantidad"]) * float(item["precio_venta"])

            cursor.execute("""
                INSERT INTO detalle_venta (
                    id_venta, id_producto, cantidad, precio_unitario, subtotal
                )
                VALUES (%s, %s, %s, %s, %s)
            """, (
                id_venta, item["id_producto"], item["cantidad"],
                item["precio_venta"], subtotal
            ))

            cursor.execute("""
                INSERT INTO movimientos_inventario (
                    id_producto, id_tipo_movimiento, cantidad,
                    referencia, id_venta, observaciones
                )
                VALUES (%s, %s, %s, %s, %s, %s)
            """, (
                item["id_producto"], id_tipo_movimiento, item["cantidad"],
                folio, id_venta, "Salida por venta"
            ))

        conn.commit()

        session["carrito"] = {}
        flash(f"Venta realizada correctamente. Folio: {folio} | Cambio: ${cambio:.2f}")
        return redirect(url_for("detalle_venta", id_venta=id_venta))

    except Exception as e:
        if conn is not None:
            try:
                conn.rollback()
            except Exception:
                pass
        session["mensaje"] = f"Error al finalizar venta: {e}"
        return redirect(url_for("pos"))
    finally:
        if cursor is not None:
            try:
                cursor.close()
            except Exception:
                pass
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass

@app.route("/productos")
@login_requerido
def productos():
    try:
        buscar = request.args.get("buscar", "").strip()
        conn = get_connection()
        cursor = conn.cursor()

        if buscar:
            if buscar.isdigit():
                cursor.execute("""
                    SELECT p.id_producto, p.codigo_barras, p.nombre, p.descripcion, c.nombre AS categoria,
                           u.abreviatura AS unidad, p.precio_compra, p.precio_venta, p.activo, p.imagen
                    FROM productos p
                    INNER JOIN categorias c ON p.id_categoria = c.id_categoria
                    INNER JOIN unidades_medida u ON p.id_unidad = u.id_unidad
                    WHERE p.activo = 1 AND (p.id_producto = %s OR p.nombre LIKE %s)
                    ORDER BY p.id_producto
                """, (int(buscar), f"%{buscar}%"))
            else:
                cursor.execute("""
                    SELECT p.id_producto, p.codigo_barras, p.nombre, p.descripcion, c.nombre AS categoria,
                           u.abreviatura AS unidad, p.precio_compra, p.precio_venta, p.activo, p.imagen
                    FROM productos p
                    INNER JOIN categorias c ON p.id_categoria = c.id_categoria
                    INNER JOIN unidades_medida u ON p.id_unidad = u.id_unidad
                    WHERE p.activo = 1 AND p.nombre LIKE %s
                    ORDER BY p.id_producto
                """, (f"%{buscar}%",))
        else:
            cursor.execute("""
                SELECT p.id_producto, p.codigo_barras, p.nombre, p.descripcion, c.nombre AS categoria,
                       u.abreviatura AS unidad, p.precio_compra, p.precio_venta, p.activo, p.imagen
                FROM productos p
                INNER JOIN categorias c ON p.id_categoria = c.id_categoria
                INNER JOIN unidades_medida u ON p.id_unidad = u.id_unidad
                WHERE p.activo = 1
                ORDER BY p.id_producto
            """)

        lista_productos = cursor.fetchall()

        if buscar and len(lista_productos) == 0:
            flash(f"Registro no encontrado para la búsqueda: '{buscar}'")

        cursor.close()
        conn.close()

        return render_template("productos.html", productos=lista_productos, buscar=buscar)
    except Exception as e:
        return f"Error al cargar productos: {e}"

# ==========================================
# API AUTOCOMPLETADO
# ==========================================
@app.route("/api/productos/sugerencias")
@login_requerido
def api_sugerencias_productos():
    from flask import jsonify
    q = request.args.get("q", "").strip()
    if not q or len(q) < 2:
        return jsonify([])
    try:
        conn = get_connection()
        cursor = conn.cursor()
        cursor.execute("""
            SELECT nombre, codigo_barras
            FROM productos
            WHERE activo = 1 AND (nombre LIKE %s OR codigo_barras LIKE %s)
            ORDER BY nombre
            LIMIT 10
        """, (f"%{q}%", f"%{q}%"))
        rows = cursor.fetchall()
        cursor.close()
        conn.close()
        return jsonify([{"nombre": r[0], "codigo": r[1]} for r in rows])
    except Exception as e:
        return jsonify([])


def _sugerir_categoria_por_prefijo(cursor, codigo):
    """A partir del inicio del código de barras, busca en la tabla de
    referencia 'prefijos_categoria' el prefijo MÁS LARGO que coincida y
    devuelve la categoría sugerida. Devuelve None si no hay coincidencia.

    El prefijo identifica a la marca/fabricante, así que esto es solo una
    SUGERENCIA: en el formulario el usuario siempre puede cambiarla."""
    if not codigo:
        return None
    cursor.execute("""
        SELECT pc.prefijo, pc.id_categoria, c.nombre, pc.etiqueta
        FROM prefijos_categoria pc
        INNER JOIN categorias c ON pc.id_categoria = c.id_categoria
        WHERE pc.activo = 1
          AND c.activo = 1
          AND %s LIKE CONCAT(pc.prefijo, '%%')
        ORDER BY CHAR_LENGTH(pc.prefijo) DESC
        LIMIT 1
    """, (codigo,))
    fila = cursor.fetchone()
    if not fila:
        return None
    return {
        "prefijo": fila[0],
        "id_categoria": fila[1],
        "categoria": fila[2],
        "etiqueta": fila[3] or "",
    }


@app.route("/api/productos/por_codigo")
@login_requerido
def api_producto_por_codigo():
    """Devuelve los datos de un producto a partir de su código de barras.
    Se usa en el formulario 'Nuevo Producto' para autorrellenar cuando el
    código ya existe. No filtra por 'activo' para permitir reactivar bajas.

    Si el código NO existe todavía, intenta sugerir la categoría a partir
    del prefijo (tabla 'prefijos_categoria')."""
    from flask import jsonify
    codigo = request.args.get("codigo", "").strip()
    if not codigo:
        return jsonify({"existe": False, "sugerencia": None})
    try:
        conn = get_connection()
        cursor = conn.cursor()
        cursor.execute("""
            SELECT id_producto, nombre, descripcion, id_categoria, id_unidad,
                   precio_compra, precio_venta, activo
            FROM productos
            WHERE codigo_barras = %s
            LIMIT 1
        """, (codigo,))
        p = cursor.fetchone()

        if not p:
            sugerencia = _sugerir_categoria_por_prefijo(cursor, codigo)
            cursor.close()
            conn.close()
            return jsonify({"existe": False, "sugerencia": sugerencia})

        cursor.close()
        conn.close()
    except Exception:
        return jsonify({"existe": False, "sugerencia": None})

    return jsonify({
        "existe": True,
        "id_producto": p[0],
        "nombre": p[1],
        "descripcion": p[2] or "",
        "id_categoria": p[3],
        "id_unidad": p[4],
        "precio_compra": float(p[5]) if p[5] is not None else "",
        "precio_venta": float(p[6]) if p[6] is not None else "",
        "activo": str(p[7]),
    })

# ==========================================
# STOCK
# ==========================================
@app.route("/stock")
@login_requerido
def stock():
    try:
        buscar = request.args.get("buscar", "").strip()
        conn = get_connection()
        cursor = conn.cursor()

        if buscar:
            cursor.execute("""
                SELECT vs.id_producto, vs.nombre, vs.codigo_barras,
                       vs.stock_actual, p.stock_minimo
                FROM vw_stock_productos vs
                INNER JOIN productos p ON vs.id_producto = p.id_producto
                WHERE p.activo = 1
                  AND (vs.nombre LIKE %s OR vs.codigo_barras LIKE %s)
                ORDER BY vs.id_producto
            """, (f"%{buscar}%", f"%{buscar}%"))
        else:
            cursor.execute("""
                SELECT vs.id_producto, vs.nombre, vs.codigo_barras,
                       vs.stock_actual, p.stock_minimo
                FROM vw_stock_productos vs
                INNER JOIN productos p ON vs.id_producto = p.id_producto
                WHERE p.activo = 1
                ORDER BY vs.id_producto
            """)

        lista_stock = cursor.fetchall()
        cursor.close()
        conn.close()

        return render_template("stock.html", stock=lista_stock, buscar=buscar)
    except Exception as e:
        return f"Error al cargar stock: {e}"

# ==========================================
# ALTAS PRODUCTOS
# ==========================================
@app.route("/agregar_producto", methods=["GET", "POST"])
@login_requerido
@admin_requerido
def agregar_producto():
    conn = None
    cursor = None
    try:
        conn = get_connection()
        cursor = conn.cursor()

        if request.method == "POST":
            codigo_barras = request.form["codigo_barras"].strip()
            nombre = request.form["nombre"].strip()
            descripcion = request.form["descripcion"].strip()
            id_categoria = request.form["id_categoria"]
            id_unidad = request.form["id_unidad"]
            precio_compra = request.form["precio_compra"]
            precio_venta = request.form["precio_venta"]
            activo = request.form["activo"]

            # Validación profesional de precios desde Flask
            try:
                precio_compra_valor = float(precio_compra) if precio_compra else 0
                precio_venta_valor = float(precio_venta)
            except ValueError:
                flash("Los precios deben ser valores numéricos.")
                return redirect(request.url)

            if precio_compra and precio_compra_valor <= 0:
                flash("El precio de compra debe ser mayor a cero.")
                return redirect(request.url)

            if precio_venta_valor <= 0:
                flash("El precio de venta debe ser mayor a cero.")
                return redirect(request.url)

            # Validar que la categoría y unidad seleccionadas estén activas
            cursor.execute("SELECT id_categoria FROM categorias WHERE id_categoria = %s AND activo = 1", (id_categoria,))
            categoria_valida = cursor.fetchone()

            if not categoria_valida:
                flash("La categoría seleccionada no existe o está inactiva.")
                return redirect(request.url)

            cursor.execute("SELECT id_unidad FROM unidades_medida WHERE id_unidad = %s AND activo = 1", (id_unidad,))
            unidad_valida = cursor.fetchone()

            if not unidad_valida:
                flash("La unidad seleccionada no existe o está inactiva.")
                return redirect(request.url)

            # ¿El código de barras ya existe? Si es así, se ACTUALIZA (upsert);
            # si no, se da de alta como producto nuevo.
            cursor.execute("""
                SELECT id_producto
                FROM productos
                WHERE codigo_barras = %s
                LIMIT 1
            """, (codigo_barras,))
            existe = cursor.fetchone()

            # Imagen: si suben una nueva se guarda; si no, en alta se usa la
            # imagen por defecto y en actualización se conserva la actual.
            nueva_imagen = None
            file = request.files.get("imagen")
            if file and file.filename != "":
                filename = secure_filename(file.filename)
                nombre_unico = datetime.now().strftime("%Y%m%d%H%M%S_") + filename
                ruta_guardado = os.path.join(app.config["UPLOAD_FOLDER"], nombre_unico)
                file.save(ruta_guardado)
                nueva_imagen = nombre_unico

            if existe:
                if nueva_imagen:
                    cursor.execute("""
                        UPDATE productos
                        SET nombre=%s, descripcion=%s, id_categoria=%s, id_unidad=%s,
                            precio_compra=%s, precio_venta=%s, activo=%s, imagen=%s
                        WHERE codigo_barras=%s
                    """, (
                        nombre, descripcion, id_categoria, id_unidad,
                        precio_compra_valor if precio_compra else None,
                        precio_venta_valor, activo, nueva_imagen, codigo_barras
                    ))
                else:
                    cursor.execute("""
                        UPDATE productos
                        SET nombre=%s, descripcion=%s, id_categoria=%s, id_unidad=%s,
                            precio_compra=%s, precio_venta=%s, activo=%s
                        WHERE codigo_barras=%s
                    """, (
                        nombre, descripcion, id_categoria, id_unidad,
                        precio_compra_valor if precio_compra else None,
                        precio_venta_valor, activo, codigo_barras
                    ))

                conn.commit()
                cursor.close()
                conn.close()

                flash(f"Producto '{nombre}' actualizado correctamente.")
                return redirect(url_for("productos"))

            cursor.execute("""
                INSERT INTO productos (
                    codigo_barras, nombre, descripcion, id_categoria, id_unidad,
                    precio_compra, precio_venta, activo, imagen
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
            """, (
                codigo_barras,
                nombre,
                descripcion,
                id_categoria,
                id_unidad,
                precio_compra_valor if precio_compra else None,
                precio_venta_valor,
                activo,
                nueva_imagen if nueva_imagen else "default.png"
            ))

            conn.commit()
            cursor.close()
            conn.close()

            flash(f"Producto '{nombre}' agregado correctamente.")
            return redirect(url_for("productos"))

        cursor.execute("SELECT id_categoria, nombre FROM categorias WHERE activo = 1 ORDER BY nombre")
        categorias = cursor.fetchall()
        cursor.execute("SELECT id_unidad, nombre FROM unidades_medida WHERE activo = 1 ORDER BY nombre")
        unidades = cursor.fetchall()

        cursor.close()
        conn.close()

        return render_template("agregar_producto.html", categorias=categorias, unidades=unidades)
    except Exception as e:
        return f"Error al agregar producto: {e}"
    finally:
        # Garantiza cerrar la conexión aunque una validación regrese antes de tiempo
        if cursor is not None:
            try:
                cursor.close()
            except Exception:
                pass
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass

# ==========================================
# MODIFICACIONES PRODUCTOS
# ==========================================
@app.route("/editar_producto/<int:id_producto>", methods=["GET", "POST"])
@login_requerido
@admin_requerido
def editar_producto(id_producto):
    conn = None
    cursor = None
    try:
        conn = get_connection()
        cursor = conn.cursor()

        # Verificar que exista el producto.
        # Se seleccionan columnas explícitas en el orden que espera la plantilla
        # (0=id, 1=codigo, 2=nombre, 3=descripcion, 4=categoria, 5=unidad,
        #  6=precio_compra, 7=precio_venta, 8=activo, 9=imagen). Antes se usaba
        # SELECT *, que desfasaba los índices y mostraba 'stock' donde iba la imagen.
        cursor.execute("""
            SELECT id_producto, codigo_barras, nombre, descripcion, id_categoria,
                   id_unidad, precio_compra, precio_venta, activo, imagen
            FROM productos
            WHERE id_producto = %s
        """, (id_producto,))
        producto = cursor.fetchone()

        if not producto:
            cursor.close()
            conn.close()
            flash("El producto que intentas modificar no existe.")
            return redirect(url_for("productos"))

        if request.method == "POST":
            # OJO: no modificamos id_producto
            # Si quieres, también puedes dejar codigo_barras solo lectura en el HTML
            codigo_barras = producto[1]  # Campo llave protegido: se conserva el código original
            nombre = request.form["nombre"].strip()
            descripcion = request.form["descripcion"].strip()
            id_categoria = request.form["id_categoria"]
            id_unidad = request.form["id_unidad"]
            precio_compra = request.form["precio_compra"]
            precio_venta = request.form["precio_venta"]
            activo = request.form["activo"]

            # Validación profesional de precios desde Flask
            try:
                precio_compra_valor = float(precio_compra) if precio_compra else 0
                precio_venta_valor = float(precio_venta)
            except ValueError:
                flash("Los precios deben ser valores numéricos.")
                return redirect(request.url)

            if precio_compra and precio_compra_valor <= 0:
                flash("El precio de compra debe ser mayor a cero.")
                return redirect(request.url)

            if precio_venta_valor <= 0:
                flash("El precio de venta debe ser mayor a cero.")
                return redirect(request.url)

            # Validar que la categoría y unidad seleccionadas estén activas
            cursor.execute("SELECT id_categoria FROM categorias WHERE id_categoria = %s AND activo = 1", (id_categoria,))
            categoria_valida = cursor.fetchone()

            if not categoria_valida:
                flash("La categoría seleccionada no existe o está inactiva.")
                return redirect(request.url)

            cursor.execute("SELECT id_unidad FROM unidades_medida WHERE id_unidad = %s AND activo = 1", (id_unidad,))
            unidad_valida = cursor.fetchone()

            if not unidad_valida:
                flash("La unidad seleccionada no existe o está inactiva.")
                return redirect(request.url)

            # Validar que el código de barras no se repita en otro producto
            cursor.execute("""
                SELECT id_producto
                FROM productos
                WHERE codigo_barras = %s AND id_producto <> %s
                LIMIT 1
            """, (codigo_barras, id_producto))
            repetido = cursor.fetchone()

            if repetido:
                flash("Ya existe otro producto con ese código de barras.")

                cursor.execute("SELECT id_categoria, nombre FROM categorias WHERE activo = 1 ORDER BY nombre")
                categorias = cursor.fetchall()
                cursor.execute("SELECT id_unidad, nombre FROM unidades_medida WHERE activo = 1 ORDER BY nombre")
                unidades = cursor.fetchall()

                cursor.close()
                conn.close()
                return render_template(
                    "editar_producto.html",
                    producto=producto,
                    categorias=categorias,
                    unidades=unidades
                )

            nuevo_nombre_imagen = None
            file = request.files.get("imagen")

            if file and file.filename != "":
                filename = secure_filename(file.filename)
                nombre_unico = datetime.now().strftime("%Y%m%d%H%M%S_") + filename
                ruta_guardado = os.path.join(app.config["UPLOAD_FOLDER"], nombre_unico)
                file.save(ruta_guardado)
                nuevo_nombre_imagen = nombre_unico

            if nuevo_nombre_imagen:
                cursor.execute("""
                    UPDATE productos
                    SET codigo_barras=%s, nombre=%s, descripcion=%s, id_categoria=%s,
                        id_unidad=%s, precio_compra=%s, precio_venta=%s, activo=%s, imagen=%s
                    WHERE id_producto=%s
                """, (
                    codigo_barras,
                    nombre,
                    descripcion,
                    id_categoria,
                    id_unidad,
                    precio_compra_valor if precio_compra else None,
                    precio_venta_valor,
                    activo,
                    nuevo_nombre_imagen,
                    id_producto
                ))
            else:
                cursor.execute("""
                    UPDATE productos
                    SET codigo_barras=%s, nombre=%s, descripcion=%s, id_categoria=%s,
                        id_unidad=%s, precio_compra=%s, precio_venta=%s, activo=%s
                    WHERE id_producto=%s
                """, (
                    codigo_barras,
                    nombre,
                    descripcion,
                    id_categoria,
                    id_unidad,
                    precio_compra_valor if precio_compra else None,
                    precio_venta_valor,
                    activo,
                    id_producto
                ))

            conn.commit()
            cursor.close()
            conn.close()

            flash(f"Producto '{nombre}' actualizado correctamente.")
            return redirect(url_for("productos"))

        cursor.execute("SELECT id_categoria, nombre FROM categorias WHERE activo = 1 ORDER BY nombre")
        categorias = cursor.fetchall()
        cursor.execute("SELECT id_unidad, nombre FROM unidades_medida WHERE activo = 1 ORDER BY nombre")
        unidades = cursor.fetchall()

        cursor.close()
        conn.close()

        return render_template(
            "editar_producto.html",
            producto=producto,
            categorias=categorias,
            unidades=unidades
        )
    except Exception as e:
        return f"Error al editar producto: {e}"
    finally:
        # Garantiza cerrar la conexión aunque una validación regrese antes de tiempo
        if cursor is not None:
            try:
                cursor.close()
            except Exception:
                pass
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass

# ==========================================
# BAJAS PRODUCTOS
# ==========================================
@app.route("/confirmar_eliminar_producto/<int:id_producto>")
@login_requerido
@admin_requerido
def confirmar_eliminar_producto(id_producto):
    try:
        conn = get_connection()
        cursor = conn.cursor()

        cursor.execute("""
            SELECT id_producto, codigo_barras, nombre, descripcion, precio_venta, activo, imagen
            FROM productos
            WHERE id_producto = %s
        """, (id_producto,))
        producto = cursor.fetchone()

        cursor.close()
        conn.close()

        if not producto:
            flash("El producto no existe.")
            return redirect(url_for("productos"))

        return render_template("confirmar_eliminar_producto.html", producto=producto)
    except Exception as e:
        return f"Error al cargar confirmación de eliminación: {e}"

@app.route("/eliminar_producto/<int:id_producto>", methods=["POST"])
@login_requerido
@admin_requerido
def eliminar_producto(id_producto):
    try:
        conn = get_connection()
        cursor = conn.cursor()

        cursor.execute("SELECT id_producto, nombre FROM productos WHERE id_producto = %s", (id_producto,))
        producto = cursor.fetchone()

        if not producto:
            cursor.close()
            conn.close()
            flash("El producto no existe.")
            return redirect(url_for("productos"))

        cursor.execute("UPDATE productos SET activo = 0 WHERE id_producto = %s", (id_producto,))
        conn.commit()

        cursor.close()
        conn.close()

        flash("Producto dado de baja correctamente. El historial se conserva en la base de datos.")
        return redirect(url_for("productos"))
    except Exception as e:
        return f"Error al dar de baja el producto: {e}"

# ==========================================
# MOVIMIENTOS INVENTARIO
# ==========================================
@app.route("/agregar_movimiento", methods=["GET", "POST"])
@login_requerido
@admin_requerido
def agregar_movimiento():
    try:
        conn = get_connection()
        cursor = conn.cursor()

        if request.method == "POST":
            id_producto = request.form["id_producto"]
            id_tipo_movimiento = request.form["id_tipo_movimiento"]
            cantidad = request.form["cantidad"]
            referencia = request.form["referencia"]
            observaciones = request.form["observaciones"]

            # Validación profesional de cantidad desde Flask
            try:
                cantidad_valor = int(cantidad)
            except ValueError:
                flash("La cantidad debe ser un número entero.")
                return redirect(url_for("agregar_movimiento"))

            if cantidad_valor <= 0:
                flash("La cantidad debe ser mayor a cero.")
                return redirect(url_for("agregar_movimiento"))

            # Validar que el tipo de movimiento exista
            cursor.execute("""
                SELECT afecta_stock
                FROM tipos_movimiento
                WHERE id_tipo_movimiento = %s
            """, (id_tipo_movimiento,))
            tipo = cursor.fetchone()

            if not tipo:
                flash("El tipo de movimiento seleccionado no existe.")
                return redirect(url_for("agregar_movimiento"))

            afecta_stock = str(tipo[0]).upper()

            # Si es salida de inventario, validar que haya stock suficiente
            if afecta_stock == "SALIDA":
                cursor.execute("""
                    SELECT COALESCE(stock_actual, 0)
                    FROM vw_stock_productos
                    WHERE id_producto = %s
                """, (id_producto,))
                stock = cursor.fetchone()
                stock_actual = int(stock[0]) if stock else 0

                if cantidad_valor > stock_actual:
                    flash("No hay stock suficiente para realizar la salida de inventario.")
                    return redirect(url_for("agregar_movimiento"))

            cursor.execute("""
                INSERT INTO movimientos_inventario (
                    id_producto, id_tipo_movimiento, cantidad, referencia, observaciones
                )
                VALUES (%s, %s, %s, %s, %s)
            """, (id_producto, id_tipo_movimiento, cantidad_valor, referencia, observaciones))

            conn.commit()
            cursor.close()
            conn.close()

            flash("Movimiento agregado correctamente al inventario.")
            return redirect(url_for("stock"))

        cursor.execute("SELECT id_producto, nombre FROM productos WHERE activo = 1 ORDER BY nombre")
        productos = cursor.fetchall()
        cursor.execute("SELECT id_tipo_movimiento, nombre, afecta_stock FROM tipos_movimiento ORDER BY nombre")
        tipos_movimiento = cursor.fetchall()

        cursor.close()
        conn.close()

        return render_template(
            "agregar_movimiento.html",
            productos=productos,
            tipos_movimiento=tipos_movimiento
        )
    except Exception as e:
        return f"Error al agregar movimiento: {e}"


# ==========================================
# CONSULTA / MODIFICACIÓN / BAJA DE MOVIMIENTOS
# ==========================================
@app.route("/movimientos")
@login_requerido
def movimientos():
    try:
        buscar = request.args.get("buscar", "").strip()

        conn = get_connection()
        cursor = conn.cursor()

        if buscar:
            if buscar.isdigit():
                cursor.execute("""
                    SELECT
                        m.id_movimiento,
                        m.fecha_hora,
                        p.nombre,
                        p.codigo_barras,
                        tm.nombre,
                        tm.afecta_stock,
                        m.cantidad,
                        m.referencia,
                        m.id_venta,
                        m.observaciones
                    FROM movimientos_inventario m
                    INNER JOIN productos p ON m.id_producto = p.id_producto
                    INNER JOIN tipos_movimiento tm ON m.id_tipo_movimiento = tm.id_tipo_movimiento
                    WHERE m.id_movimiento = %s
                       OR p.nombre LIKE %s
                       OR p.codigo_barras LIKE %s
                       OR m.referencia LIKE %s
                    ORDER BY m.fecha_hora DESC
                """, (int(buscar), f"%{buscar}%", f"%{buscar}%", f"%{buscar}%"))
            else:
                cursor.execute("""
                    SELECT
                        m.id_movimiento,
                        m.fecha_hora,
                        p.nombre,
                        p.codigo_barras,
                        tm.nombre,
                        tm.afecta_stock,
                        m.cantidad,
                        m.referencia,
                        m.id_venta,
                        m.observaciones
                    FROM movimientos_inventario m
                    INNER JOIN productos p ON m.id_producto = p.id_producto
                    INNER JOIN tipos_movimiento tm ON m.id_tipo_movimiento = tm.id_tipo_movimiento
                    WHERE p.nombre LIKE %s
                       OR p.codigo_barras LIKE %s
                       OR m.referencia LIKE %s
                       OR m.observaciones LIKE %s
                    ORDER BY m.fecha_hora DESC
                """, (f"%{buscar}%", f"%{buscar}%", f"%{buscar}%", f"%{buscar}%"))
        else:
            cursor.execute("""
                SELECT
                    m.id_movimiento,
                    m.fecha_hora,
                    p.nombre,
                    p.codigo_barras,
                    tm.nombre,
                    tm.afecta_stock,
                    m.cantidad,
                    m.referencia,
                    m.id_venta,
                    m.observaciones
                FROM movimientos_inventario m
                INNER JOIN productos p ON m.id_producto = p.id_producto
                INNER JOIN tipos_movimiento tm ON m.id_tipo_movimiento = tm.id_tipo_movimiento
                ORDER BY m.fecha_hora DESC
                LIMIT 100
            """)

        lista_movimientos = cursor.fetchall()

        if buscar and len(lista_movimientos) == 0:
            flash(f"No se encontraron movimientos para la búsqueda: '{buscar}'")

        cursor.close()
        conn.close()

        return render_template("movimientos.html", movimientos=lista_movimientos, buscar=buscar)

    except Exception as e:
        return f"Error al cargar movimientos: {e}"


@app.route("/editar_movimiento/<int:id_movimiento>", methods=["GET", "POST"])
@login_requerido
@admin_requerido
def editar_movimiento(id_movimiento):
    try:
        conn = get_connection()
        cursor = conn.cursor()

        cursor.execute("""
            SELECT
                m.id_movimiento,
                m.id_producto,
                p.nombre,
                m.id_tipo_movimiento,
                tm.nombre,
                tm.afecta_stock,
                m.cantidad,
                m.referencia,
                m.id_venta,
                m.observaciones
            FROM movimientos_inventario m
            INNER JOIN productos p ON m.id_producto = p.id_producto
            INNER JOIN tipos_movimiento tm ON m.id_tipo_movimiento = tm.id_tipo_movimiento
            WHERE m.id_movimiento = %s
        """, (id_movimiento,))
        movimiento = cursor.fetchone()

        if not movimiento:
            cursor.close()
            conn.close()
            flash("El movimiento no existe.")
            return redirect(url_for("movimientos"))

        if movimiento[8] is not None:
            cursor.close()
            conn.close()
            flash("Este movimiento fue generado por una venta y no puede modificarse.")
            return redirect(url_for("movimientos"))

        if request.method == "POST":
            id_producto = request.form["id_producto"]
            id_tipo_movimiento = request.form["id_tipo_movimiento"]
            cantidad = request.form["cantidad"]
            referencia = request.form["referencia"].strip()
            observaciones = request.form["observaciones"].strip()

            try:
                cantidad_valor = int(cantidad)
            except ValueError:
                flash("La cantidad debe ser un número entero.")
                return redirect(url_for("editar_movimiento", id_movimiento=id_movimiento))

            if cantidad_valor <= 0:
                flash("La cantidad debe ser mayor a cero.")
                return redirect(url_for("editar_movimiento", id_movimiento=id_movimiento))

            cursor.execute("""
                SELECT afecta_stock
                FROM tipos_movimiento
                WHERE id_tipo_movimiento = %s
            """, (id_tipo_movimiento,))
            tipo_nuevo = cursor.fetchone()

            if not tipo_nuevo:
                flash("El tipo de movimiento seleccionado no existe.")
                return redirect(url_for("editar_movimiento", id_movimiento=id_movimiento))

            afecta_nuevo = str(tipo_nuevo[0]).upper()

            # Calcular stock base antes de aplicar el cambio del movimiento actual
            cursor.execute("""
                SELECT COALESCE(stock_actual, 0)
                FROM vw_stock_productos
                WHERE id_producto = %s
            """, (id_producto,))
            stock = cursor.fetchone()
            stock_actual = int(stock[0]) if stock else 0

            mismo_producto = int(id_producto) == int(movimiento[1])
            afecta_anterior = str(movimiento[5]).upper()
            cantidad_anterior = int(movimiento[6])

            if mismo_producto:
                if afecta_anterior == "ENTRADA":
                    stock_base = stock_actual - cantidad_anterior
                else:
                    stock_base = stock_actual + cantidad_anterior
            else:
                stock_base = stock_actual

            if afecta_nuevo == "SALIDA" and cantidad_valor > stock_base:
                flash("No hay stock suficiente para cambiar este movimiento a salida.")
                return redirect(url_for("editar_movimiento", id_movimiento=id_movimiento))

            cursor.execute("""
                UPDATE movimientos_inventario
                SET id_producto = %s,
                    id_tipo_movimiento = %s,
                    cantidad = %s,
                    referencia = %s,
                    observaciones = %s
                WHERE id_movimiento = %s
            """, (
                id_producto,
                id_tipo_movimiento,
                cantidad_valor,
                referencia,
                observaciones,
                id_movimiento
            ))

            conn.commit()
            cursor.close()
            conn.close()

            flash("Movimiento actualizado correctamente.")
            return redirect(url_for("movimientos"))

        cursor.execute("SELECT id_producto, nombre FROM productos WHERE activo = 1 ORDER BY nombre")
        productos = cursor.fetchall()

        cursor.execute("SELECT id_tipo_movimiento, nombre, afecta_stock FROM tipos_movimiento ORDER BY nombre")
        tipos_movimiento = cursor.fetchall()

        cursor.close()
        conn.close()

        return render_template(
            "editar_movimiento.html",
            movimiento=movimiento,
            productos=productos,
            tipos_movimiento=tipos_movimiento
        )

    except Exception as e:
        return f"Error al editar movimiento: {e}"


@app.route("/confirmar_eliminar_movimiento/<int:id_movimiento>")
@login_requerido
@admin_requerido
def confirmar_eliminar_movimiento(id_movimiento):
    try:
        conn = get_connection()
        cursor = conn.cursor()

        cursor.execute("""
            SELECT
                m.id_movimiento,
                m.fecha_hora,
                p.nombre,
                p.codigo_barras,
                tm.nombre,
                tm.afecta_stock,
                m.cantidad,
                m.referencia,
                m.id_venta,
                m.observaciones
            FROM movimientos_inventario m
            INNER JOIN productos p ON m.id_producto = p.id_producto
            INNER JOIN tipos_movimiento tm ON m.id_tipo_movimiento = tm.id_tipo_movimiento
            WHERE m.id_movimiento = %s
        """, (id_movimiento,))
        movimiento = cursor.fetchone()

        cursor.close()
        conn.close()

        if not movimiento:
            flash("El movimiento no existe.")
            return redirect(url_for("movimientos"))

        return render_template("confirmar_eliminar_movimiento.html", movimiento=movimiento)

    except Exception as e:
        return f"Error al cargar confirmación de movimiento: {e}"


@app.route("/eliminar_movimiento/<int:id_movimiento>", methods=["POST"])
@login_requerido
@admin_requerido
def eliminar_movimiento(id_movimiento):
    try:
        conn = get_connection()
        cursor = conn.cursor()

        cursor.execute("""
            SELECT
                m.id_movimiento,
                m.id_producto,
                tm.afecta_stock,
                m.cantidad,
                m.id_venta
            FROM movimientos_inventario m
            INNER JOIN tipos_movimiento tm ON m.id_tipo_movimiento = tm.id_tipo_movimiento
            WHERE m.id_movimiento = %s
        """, (id_movimiento,))
        movimiento = cursor.fetchone()

        if not movimiento:
            cursor.close()
            conn.close()
            flash("El movimiento no existe.")
            return redirect(url_for("movimientos"))

        if movimiento[4] is not None:
            cursor.close()
            conn.close()
            flash("Este movimiento fue generado por una venta y no puede eliminarse.")
            return redirect(url_for("movimientos"))

        afecta_stock = str(movimiento[2]).upper()
        cantidad = int(movimiento[3])

        # Si elimino una entrada, el stock bajaría. Validamos que no quede negativo.
        if afecta_stock == "ENTRADA":
            cursor.execute("""
                SELECT COALESCE(stock_actual, 0)
                FROM vw_stock_productos
                WHERE id_producto = %s
            """, (movimiento[1],))
            stock = cursor.fetchone()
            stock_actual = int(stock[0]) if stock else 0

            if stock_actual - cantidad < 0:
                cursor.close()
                conn.close()
                flash("No se puede eliminar esta entrada porque el stock quedaría negativo.")
                return redirect(url_for("movimientos"))

        cursor.execute("DELETE FROM movimientos_inventario WHERE id_movimiento = %s", (id_movimiento,))
        conn.commit()

        cursor.close()
        conn.close()

        flash("Movimiento eliminado correctamente.")
        return redirect(url_for("movimientos"))

    except Exception as e:
        return f"Error al eliminar movimiento: {e}"



# ==========================================
# CATEGORÍAS
# ==========================================
@app.route("/categorias")
@login_requerido
@admin_requerido
def categorias():
    try:
        buscar = request.args.get("buscar", "").strip()

        conn = get_connection()
        cursor = conn.cursor()

        if buscar:
            if buscar.isdigit():
                cursor.execute("""
                    SELECT id_categoria, nombre, descripcion, activo
                    FROM categorias
                    WHERE id_categoria = %s OR nombre LIKE %s
                    ORDER BY id_categoria
                """, (int(buscar), f"%{buscar}%"))
            else:
                cursor.execute("""
                    SELECT id_categoria, nombre, descripcion, activo
                    FROM categorias
                    WHERE nombre LIKE %s OR descripcion LIKE %s
                    ORDER BY id_categoria
                """, (f"%{buscar}%", f"%{buscar}%"))
        else:
            cursor.execute("""
                SELECT id_categoria, nombre, descripcion, activo
                FROM categorias
                ORDER BY id_categoria
            """)

        lista_categorias = cursor.fetchall()

        if buscar and len(lista_categorias) == 0:
            flash(f"No se encontraron categorías para la búsqueda: '{buscar}'")

        cursor.close()
        conn.close()

        return render_template("categorias.html", categorias=lista_categorias, buscar=buscar)

    except Exception as e:
        return f"Error al cargar categorías: {e}"


@app.route("/nueva_categoria", methods=["GET", "POST"])
@login_requerido
@admin_requerido
def nueva_categoria():
    try:
        if request.method == "POST":
            nombre = request.form["nombre"].strip()
            descripcion = request.form["descripcion"].strip()
            activo = request.form["activo"]

            if not nombre:
                flash("El nombre de la categoría es obligatorio.")
                return redirect(url_for("nueva_categoria"))

            conn = get_connection()
            cursor = conn.cursor()

            cursor.execute("""
                SELECT id_categoria
                FROM categorias
                WHERE nombre = %s
                LIMIT 1
            """, (nombre,))
            repetida = cursor.fetchone()

            if repetida:
                cursor.close()
                conn.close()
                flash("Ya existe una categoría registrada con ese nombre.")
                return redirect(url_for("nueva_categoria"))

            cursor.execute("""
                INSERT INTO categorias (nombre, descripcion, activo)
                VALUES (%s, %s, %s)
            """, (nombre, descripcion, activo))

            conn.commit()
            cursor.close()
            conn.close()

            flash("Categoría registrada correctamente.")
            return redirect(url_for("categorias"))

        return render_template("nueva_categoria.html")

    except Exception as e:
        return f"Error al registrar categoría: {e}"


@app.route("/editar_categoria/<int:id_categoria>", methods=["GET", "POST"])
@login_requerido
@admin_requerido
def editar_categoria(id_categoria):
    try:
        conn = get_connection()
        cursor = conn.cursor()

        cursor.execute("""
            SELECT id_categoria, nombre, descripcion, activo
            FROM categorias
            WHERE id_categoria = %s
        """, (id_categoria,))
        categoria = cursor.fetchone()

        if not categoria:
            cursor.close()
            conn.close()
            flash("La categoría no existe.")
            return redirect(url_for("categorias"))

        if request.method == "POST":
            nombre = request.form["nombre"].strip()
            descripcion = request.form["descripcion"].strip()
            activo = request.form["activo"]

            if not nombre:
                flash("El nombre de la categoría es obligatorio.")
                return redirect(url_for("editar_categoria", id_categoria=id_categoria))

            cursor.execute("""
                SELECT id_categoria
                FROM categorias
                WHERE nombre = %s AND id_categoria <> %s
                LIMIT 1
            """, (nombre, id_categoria))
            repetida = cursor.fetchone()

            if repetida:
                flash("Ya existe otra categoría registrada con ese nombre.")
                return redirect(url_for("editar_categoria", id_categoria=id_categoria))

            cursor.execute("""
                UPDATE categorias
                SET nombre = %s,
                    descripcion = %s,
                    activo = %s
                WHERE id_categoria = %s
            """, (nombre, descripcion, activo, id_categoria))

            conn.commit()
            cursor.close()
            conn.close()

            flash("Categoría actualizada correctamente.")
            return redirect(url_for("categorias"))

        cursor.close()
        conn.close()

        return render_template("editar_categoria.html", categoria=categoria)

    except Exception as e:
        return f"Error al editar categoría: {e}"


@app.route("/confirmar_eliminar_categoria/<int:id_categoria>")
@login_requerido
@admin_requerido
def confirmar_eliminar_categoria(id_categoria):
    try:
        conn = get_connection()
        cursor = conn.cursor()

        cursor.execute("""
            SELECT id_categoria, nombre, descripcion, activo
            FROM categorias
            WHERE id_categoria = %s
        """, (id_categoria,))
        categoria = cursor.fetchone()

        if not categoria:
            cursor.close()
            conn.close()
            flash("La categoría no existe.")
            return redirect(url_for("categorias"))

        cursor.execute("""
            SELECT COUNT(*)
            FROM productos
            WHERE id_categoria = %s AND activo = 1
        """, (id_categoria,))
        productos_ligados = cursor.fetchone()[0]

        cursor.close()
        conn.close()

        return render_template(
            "confirmar_eliminar_categoria.html",
            categoria=categoria,
            productos_ligados=productos_ligados
        )

    except Exception as e:
        return f"Error al cargar confirmación de categoría: {e}"


@app.route("/eliminar_categoria/<int:id_categoria>", methods=["POST"])
@login_requerido
@admin_requerido
def eliminar_categoria(id_categoria):
    try:
        conn = get_connection()
        cursor = conn.cursor()

        cursor.execute("""
            SELECT id_categoria, nombre
            FROM categorias
            WHERE id_categoria = %s
        """, (id_categoria,))
        categoria = cursor.fetchone()

        if not categoria:
            cursor.close()
            conn.close()
            flash("La categoría no existe.")
            return redirect(url_for("categorias"))

        cursor.execute("""
            SELECT COUNT(*)
            FROM productos
            WHERE id_categoria = %s AND activo = 1
        """, (id_categoria,))
        productos_ligados = cursor.fetchone()[0]

        if productos_ligados > 0:
            cursor.close()
            conn.close()
            flash("No se puede dar de baja la categoría porque tiene productos activos relacionados.")
            return redirect(url_for("categorias"))

        cursor.execute("""
            UPDATE categorias
            SET activo = 0
            WHERE id_categoria = %s
        """, (id_categoria,))

        conn.commit()
        cursor.close()
        conn.close()

        flash("Categoría dada de baja correctamente.")
        return redirect(url_for("categorias"))

    except Exception as e:
        return f"Error al dar de baja categoría: {e}"



# ==========================================
# PREFIJOS DE CÓDIGO DE BARRAS  ->  CATEGORÍA
# ------------------------------------------
# Tabla de referencia para identificar el tipo de producto a partir
# del inicio del código de barras (normalmente el prefijo de la marca/
# fabricante). Se usa como SUGERENCIA al dar de alta productos nuevos.
# ==========================================
@app.route("/prefijos")
@login_requerido
@admin_requerido
def prefijos():
    try:
        buscar = request.args.get("buscar", "").strip()

        conn = get_connection()
        cursor = conn.cursor()

        if buscar:
            if buscar.isdigit():
                cursor.execute("""
                    SELECT pc.id_prefijo, pc.prefijo, pc.etiqueta, c.nombre, pc.activo
                    FROM prefijos_categoria pc
                    INNER JOIN categorias c ON pc.id_categoria = c.id_categoria
                    WHERE pc.id_prefijo = %s
                       OR pc.prefijo LIKE %s
                       OR pc.etiqueta LIKE %s
                       OR c.nombre LIKE %s
                    ORDER BY CHAR_LENGTH(pc.prefijo), pc.prefijo
                """, (int(buscar), f"%{buscar}%", f"%{buscar}%", f"%{buscar}%"))
            else:
                cursor.execute("""
                    SELECT pc.id_prefijo, pc.prefijo, pc.etiqueta, c.nombre, pc.activo
                    FROM prefijos_categoria pc
                    INNER JOIN categorias c ON pc.id_categoria = c.id_categoria
                    WHERE pc.prefijo LIKE %s
                       OR pc.etiqueta LIKE %s
                       OR c.nombre LIKE %s
                    ORDER BY CHAR_LENGTH(pc.prefijo), pc.prefijo
                """, (f"%{buscar}%", f"%{buscar}%", f"%{buscar}%"))
        else:
            cursor.execute("""
                SELECT pc.id_prefijo, pc.prefijo, pc.etiqueta, c.nombre, pc.activo
                FROM prefijos_categoria pc
                INNER JOIN categorias c ON pc.id_categoria = c.id_categoria
                ORDER BY CHAR_LENGTH(pc.prefijo), pc.prefijo
            """)

        lista_prefijos = cursor.fetchall()

        if buscar and len(lista_prefijos) == 0:
            flash(f"No se encontraron prefijos para la búsqueda: '{buscar}'")

        cursor.close()
        conn.close()

        return render_template("prefijos.html", prefijos=lista_prefijos, buscar=buscar)

    except Exception as e:
        return f"Error al cargar prefijos: {e}"


def _validar_prefijo(prefijo):
    """Reglas de un prefijo: solo dígitos y entre 2 y 13 caracteres
    (un EAN-13 completo no excede 13). Devuelve (ok, mensaje)."""
    if not prefijo:
        return False, "El prefijo es obligatorio."
    if not prefijo.isdigit():
        return False, "El prefijo solo puede contener números."
    if len(prefijo) < 2 or len(prefijo) > 13:
        return False, "El prefijo debe tener entre 2 y 13 dígitos."
    return True, ""


@app.route("/nuevo_prefijo", methods=["GET", "POST"])
@login_requerido
@admin_requerido
def nuevo_prefijo():
    conn = None
    cursor = None
    try:
        conn = get_connection()
        cursor = conn.cursor()

        if request.method == "POST":
            prefijo = request.form["prefijo"].strip()
            id_categoria = request.form["id_categoria"]
            etiqueta = request.form["etiqueta"].strip()
            activo = request.form["activo"]

            ok, mensaje = _validar_prefijo(prefijo)
            if not ok:
                flash(mensaje)
                return redirect(url_for("nuevo_prefijo"))

            cursor.execute("SELECT id_categoria FROM categorias WHERE id_categoria = %s AND activo = 1", (id_categoria,))
            if not cursor.fetchone():
                flash("La categoría seleccionada no existe o está inactiva.")
                return redirect(url_for("nuevo_prefijo"))

            cursor.execute("SELECT id_prefijo FROM prefijos_categoria WHERE prefijo = %s LIMIT 1", (prefijo,))
            if cursor.fetchone():
                flash("Ya existe un prefijo registrado con ese valor.")
                return redirect(url_for("nuevo_prefijo"))

            cursor.execute("""
                INSERT INTO prefijos_categoria (prefijo, id_categoria, etiqueta, activo)
                VALUES (%s, %s, %s, %s)
            """, (prefijo, id_categoria, etiqueta or None, activo))

            conn.commit()
            cursor.close()
            conn.close()

            flash("Prefijo registrado correctamente.")
            return redirect(url_for("prefijos"))

        cursor.execute("SELECT id_categoria, nombre FROM categorias WHERE activo = 1 ORDER BY nombre")
        categorias = cursor.fetchall()

        cursor.close()
        conn.close()

        return render_template("nuevo_prefijo.html", categorias=categorias)

    except Exception as e:
        return f"Error al registrar prefijo: {e}"
    finally:
        if cursor is not None:
            try:
                cursor.close()
            except Exception:
                pass
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


@app.route("/editar_prefijo/<int:id_prefijo>", methods=["GET", "POST"])
@login_requerido
@admin_requerido
def editar_prefijo(id_prefijo):
    conn = None
    cursor = None
    try:
        conn = get_connection()
        cursor = conn.cursor()

        cursor.execute("""
            SELECT id_prefijo, prefijo, id_categoria, etiqueta, activo
            FROM prefijos_categoria
            WHERE id_prefijo = %s
        """, (id_prefijo,))
        prefijo_db = cursor.fetchone()

        if not prefijo_db:
            cursor.close()
            conn.close()
            flash("El prefijo no existe.")
            return redirect(url_for("prefijos"))

        if request.method == "POST":
            prefijo = request.form["prefijo"].strip()
            id_categoria = request.form["id_categoria"]
            etiqueta = request.form["etiqueta"].strip()
            activo = request.form["activo"]

            ok, mensaje = _validar_prefijo(prefijo)
            if not ok:
                flash(mensaje)
                return redirect(url_for("editar_prefijo", id_prefijo=id_prefijo))

            cursor.execute("SELECT id_categoria FROM categorias WHERE id_categoria = %s AND activo = 1", (id_categoria,))
            if not cursor.fetchone():
                flash("La categoría seleccionada no existe o está inactiva.")
                return redirect(url_for("editar_prefijo", id_prefijo=id_prefijo))

            cursor.execute("""
                SELECT id_prefijo FROM prefijos_categoria
                WHERE prefijo = %s AND id_prefijo <> %s
                LIMIT 1
            """, (prefijo, id_prefijo))
            if cursor.fetchone():
                flash("Ya existe otro prefijo registrado con ese valor.")
                return redirect(url_for("editar_prefijo", id_prefijo=id_prefijo))

            cursor.execute("""
                UPDATE prefijos_categoria
                SET prefijo = %s, id_categoria = %s, etiqueta = %s, activo = %s
                WHERE id_prefijo = %s
            """, (prefijo, id_categoria, etiqueta or None, activo, id_prefijo))

            conn.commit()
            cursor.close()
            conn.close()

            flash("Prefijo actualizado correctamente.")
            return redirect(url_for("prefijos"))

        cursor.execute("SELECT id_categoria, nombre FROM categorias WHERE activo = 1 ORDER BY nombre")
        categorias = cursor.fetchall()

        cursor.close()
        conn.close()

        return render_template("editar_prefijo.html", prefijo_db=prefijo_db, categorias=categorias)

    except Exception as e:
        return f"Error al editar prefijo: {e}"
    finally:
        if cursor is not None:
            try:
                cursor.close()
            except Exception:
                pass
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


@app.route("/confirmar_eliminar_prefijo/<int:id_prefijo>")
@login_requerido
@admin_requerido
def confirmar_eliminar_prefijo(id_prefijo):
    try:
        conn = get_connection()
        cursor = conn.cursor()

        cursor.execute("""
            SELECT pc.id_prefijo, pc.prefijo, pc.etiqueta, c.nombre, pc.activo
            FROM prefijos_categoria pc
            INNER JOIN categorias c ON pc.id_categoria = c.id_categoria
            WHERE pc.id_prefijo = %s
        """, (id_prefijo,))
        prefijo_db = cursor.fetchone()

        cursor.close()
        conn.close()

        if not prefijo_db:
            flash("El prefijo no existe.")
            return redirect(url_for("prefijos"))

        return render_template("confirmar_eliminar_prefijo.html", prefijo_db=prefijo_db)

    except Exception as e:
        return f"Error al cargar confirmación de prefijo: {e}"


@app.route("/eliminar_prefijo/<int:id_prefijo>", methods=["POST"])
@login_requerido
@admin_requerido
def eliminar_prefijo(id_prefijo):
    # Un prefijo es solo configuración (ningún producto lo referencia),
    # así que aquí sí aplica un borrado real.
    try:
        conn = get_connection()
        cursor = conn.cursor()

        cursor.execute("SELECT id_prefijo FROM prefijos_categoria WHERE id_prefijo = %s", (id_prefijo,))
        if not cursor.fetchone():
            cursor.close()
            conn.close()
            flash("El prefijo no existe.")
            return redirect(url_for("prefijos"))

        cursor.execute("DELETE FROM prefijos_categoria WHERE id_prefijo = %s", (id_prefijo,))
        conn.commit()

        cursor.close()
        conn.close()

        flash("Prefijo eliminado correctamente.")
        return redirect(url_for("prefijos"))

    except Exception as e:
        return f"Error al eliminar prefijo: {e}"


@app.route("/sugerir_prefijos")
@login_requerido
@admin_requerido
def sugerir_prefijos():
    """Analiza el catálogo de productos existente y propone prefijos.
    Agrupa los códigos numéricos por sus primeros 'longitud' dígitos y,
    para cada prefijo, sugiere la categoría DOMINANTE (la más repetida)
    junto con un % de confianza. El admin elige cuáles dar de alta."""
    conn = None
    cursor = None
    try:
        try:
            longitud = int(request.args.get("longitud", 7))
        except ValueError:
            longitud = 7
        if longitud < 4:
            longitud = 4
        if longitud > 12:
            longitud = 12

        conn = get_connection()
        cursor = conn.cursor()

        # Prefijos que ya están registrados (para no proponerlos de nuevo)
        cursor.execute("SELECT prefijo FROM prefijos_categoria")
        ya_registrados = {r[0] for r in cursor.fetchall()}

        cursor.execute("""
            SELECT LEFT(p.codigo_barras, %s) AS pref, p.id_categoria, c.nombre, COUNT(*)
            FROM productos p
            INNER JOIN categorias c ON p.id_categoria = c.id_categoria
            WHERE p.activo = 1
              AND p.codigo_barras REGEXP '^[0-9]+$'
              AND CHAR_LENGTH(p.codigo_barras) >= %s
            GROUP BY pref, p.id_categoria, c.nombre
        """, (longitud, longitud))
        filas = cursor.fetchall()

        cursor.close()
        conn.close()

        # Agrupar por prefijo: total de productos y conteo por categoría
        agrupado = {}
        for pref, id_cat, nombre_cat, conteo in filas:
            datos = agrupado.setdefault(pref, {"total": 0, "cats": []})
            datos["total"] += conteo
            datos["cats"].append((id_cat, nombre_cat, conteo))

        sugerencias = []
        for pref, datos in agrupado.items():
            if pref in ya_registrados:
                continue
            # Categoría dominante = la de mayor conteo dentro del prefijo
            id_cat, nombre_cat, conteo = max(datos["cats"], key=lambda x: x[2])
            total = datos["total"]
            confianza = round(conteo * 100 / total) if total else 0
            sugerencias.append({
                "prefijo": pref,
                "id_categoria": id_cat,
                "categoria": nombre_cat,
                "productos": total,
                "en_categoria": conteo,
                "confianza": confianza,
            })

        # Primero los más frecuentes y más confiables
        sugerencias.sort(key=lambda s: (s["productos"], s["confianza"]), reverse=True)

        return render_template(
            "sugerir_prefijos.html",
            sugerencias=sugerencias,
            longitud=longitud
        )

    except Exception as e:
        return f"Error al sugerir prefijos: {e}"
    finally:
        if cursor is not None:
            try:
                cursor.close()
            except Exception:
                pass
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


@app.route("/guardar_sugerencias_prefijos", methods=["POST"])
@login_requerido
@admin_requerido
def guardar_sugerencias_prefijos():
    """Da de alta los prefijos sugeridos que el admin haya marcado.
    Cada casilla envía un valor 'prefijo|id_categoria'."""
    conn = None
    cursor = None
    try:
        seleccionados = request.form.getlist("sugerencia")
        if not seleccionados:
            flash("No seleccionaste ningún prefijo para guardar.")
            return redirect(url_for("sugerir_prefijos"))

        conn = get_connection()
        cursor = conn.cursor()

        insertados = 0
        omitidos = 0
        for item in seleccionados:
            try:
                prefijo, id_categoria = item.split("|", 1)
            except ValueError:
                continue
            prefijo = prefijo.strip()

            ok, _ = _validar_prefijo(prefijo)
            if not ok:
                omitidos += 1
                continue

            # No duplicar si ya existe
            cursor.execute("SELECT id_prefijo FROM prefijos_categoria WHERE prefijo = %s LIMIT 1", (prefijo,))
            if cursor.fetchone():
                omitidos += 1
                continue

            cursor.execute("SELECT id_categoria FROM categorias WHERE id_categoria = %s AND activo = 1", (id_categoria,))
            if not cursor.fetchone():
                omitidos += 1
                continue

            cursor.execute("""
                INSERT INTO prefijos_categoria (prefijo, id_categoria, etiqueta, activo)
                VALUES (%s, %s, %s, 1)
            """, (prefijo, id_categoria, None))
            insertados += 1

        conn.commit()
        cursor.close()
        conn.close()

        if omitidos:
            flash(f"Se registraron {insertados} prefijo(s). Se omitieron {omitidos} (duplicados o inválidos).")
        else:
            flash(f"Se registraron {insertados} prefijo(s) correctamente.")
        return redirect(url_for("prefijos"))

    except Exception as e:
        if conn is not None:
            try:
                conn.rollback()
            except Exception:
                pass
        return f"Error al guardar sugerencias de prefijos: {e}"
    finally:
        if cursor is not None:
            try:
                cursor.close()
            except Exception:
                pass
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


# ==========================================
# UNIDADES DE MEDIDA
# ==========================================
@app.route("/unidades")
@login_requerido
@admin_requerido
def unidades():
    try:
        buscar = request.args.get("buscar", "").strip()

        conn = get_connection()
        cursor = conn.cursor()

        if buscar:
            if buscar.isdigit():
                cursor.execute("""
                    SELECT id_unidad, nombre, abreviatura, activo
                    FROM unidades_medida
                    WHERE id_unidad = %s OR nombre LIKE %s OR abreviatura LIKE %s
                    ORDER BY id_unidad
                """, (int(buscar), f"%{buscar}%", f"%{buscar}%"))
            else:
                cursor.execute("""
                    SELECT id_unidad, nombre, abreviatura, activo
                    FROM unidades_medida
                    WHERE nombre LIKE %s OR abreviatura LIKE %s
                    ORDER BY id_unidad
                """, (f"%{buscar}%", f"%{buscar}%"))
        else:
            cursor.execute("""
                SELECT id_unidad, nombre, abreviatura, activo
                FROM unidades_medida
                ORDER BY id_unidad
            """)

        lista_unidades = cursor.fetchall()

        if buscar and len(lista_unidades) == 0:
            flash(f"No se encontraron unidades para la búsqueda: '{buscar}'")

        cursor.close()
        conn.close()

        return render_template("unidades.html", unidades=lista_unidades, buscar=buscar)

    except Exception as e:
        return f"Error al cargar unidades: {e}"


@app.route("/nueva_unidad", methods=["GET", "POST"])
@login_requerido
@admin_requerido
def nueva_unidad():
    try:
        if request.method == "POST":
            nombre = request.form["nombre"].strip()
            abreviatura = request.form["abreviatura"].strip()
            activo = request.form["activo"]

            if not nombre:
                flash("El nombre de la unidad es obligatorio.")
                return redirect(url_for("nueva_unidad"))

            if not abreviatura:
                flash("La abreviatura es obligatoria.")
                return redirect(url_for("nueva_unidad"))

            conn = get_connection()
            cursor = conn.cursor()

            cursor.execute("""
                SELECT id_unidad
                FROM unidades_medida
                WHERE nombre = %s OR abreviatura = %s
                LIMIT 1
            """, (nombre, abreviatura))
            repetida = cursor.fetchone()

            if repetida:
                cursor.close()
                conn.close()
                flash("Ya existe una unidad con ese nombre o abreviatura.")
                return redirect(url_for("nueva_unidad"))

            cursor.execute("""
                INSERT INTO unidades_medida (nombre, abreviatura, activo)
                VALUES (%s, %s, %s)
            """, (nombre, abreviatura, activo))

            conn.commit()
            cursor.close()
            conn.close()

            flash("Unidad registrada correctamente.")
            return redirect(url_for("unidades"))

        return render_template("nueva_unidad.html")

    except Exception as e:
        return f"Error al registrar unidad: {e}"


@app.route("/editar_unidad/<int:id_unidad>", methods=["GET", "POST"])
@login_requerido
@admin_requerido
def editar_unidad(id_unidad):
    try:
        conn = get_connection()
        cursor = conn.cursor()

        cursor.execute("""
            SELECT id_unidad, nombre, abreviatura, activo
            FROM unidades_medida
            WHERE id_unidad = %s
        """, (id_unidad,))
        unidad = cursor.fetchone()

        if not unidad:
            cursor.close()
            conn.close()
            flash("La unidad no existe.")
            return redirect(url_for("unidades"))

        if request.method == "POST":
            nombre = request.form["nombre"].strip()
            abreviatura = request.form["abreviatura"].strip()
            activo = request.form["activo"]

            if not nombre:
                flash("El nombre de la unidad es obligatorio.")
                return redirect(url_for("editar_unidad", id_unidad=id_unidad))

            if not abreviatura:
                flash("La abreviatura es obligatoria.")
                return redirect(url_for("editar_unidad", id_unidad=id_unidad))

            cursor.execute("""
                SELECT id_unidad
                FROM unidades_medida
                WHERE (nombre = %s OR abreviatura = %s) AND id_unidad <> %s
                LIMIT 1
            """, (nombre, abreviatura, id_unidad))
            repetida = cursor.fetchone()

            if repetida:
                flash("Ya existe otra unidad con ese nombre o abreviatura.")
                return redirect(url_for("editar_unidad", id_unidad=id_unidad))

            cursor.execute("""
                UPDATE unidades_medida
                SET nombre = %s,
                    abreviatura = %s,
                    activo = %s
                WHERE id_unidad = %s
            """, (nombre, abreviatura, activo, id_unidad))

            conn.commit()
            cursor.close()
            conn.close()

            flash("Unidad actualizada correctamente.")
            return redirect(url_for("unidades"))

        cursor.close()
        conn.close()

        return render_template("editar_unidad.html", unidad=unidad)

    except Exception as e:
        return f"Error al editar unidad: {e}"


@app.route("/confirmar_eliminar_unidad/<int:id_unidad>")
@login_requerido
@admin_requerido
def confirmar_eliminar_unidad(id_unidad):
    try:
        conn = get_connection()
        cursor = conn.cursor()

        cursor.execute("""
            SELECT id_unidad, nombre, abreviatura, activo
            FROM unidades_medida
            WHERE id_unidad = %s
        """, (id_unidad,))
        unidad = cursor.fetchone()

        if not unidad:
            cursor.close()
            conn.close()
            flash("La unidad no existe.")
            return redirect(url_for("unidades"))

        cursor.execute("""
            SELECT COUNT(*)
            FROM productos
            WHERE id_unidad = %s AND activo = 1
        """, (id_unidad,))
        productos_ligados = cursor.fetchone()[0]

        cursor.close()
        conn.close()

        return render_template(
            "confirmar_eliminar_unidad.html",
            unidad=unidad,
            productos_ligados=productos_ligados
        )

    except Exception as e:
        return f"Error al cargar confirmación de unidad: {e}"


@app.route("/eliminar_unidad/<int:id_unidad>", methods=["POST"])
@login_requerido
@admin_requerido
def eliminar_unidad(id_unidad):
    try:
        conn = get_connection()
        cursor = conn.cursor()

        cursor.execute("""
            SELECT id_unidad, nombre
            FROM unidades_medida
            WHERE id_unidad = %s
        """, (id_unidad,))
        unidad = cursor.fetchone()

        if not unidad:
            cursor.close()
            conn.close()
            flash("La unidad no existe.")
            return redirect(url_for("unidades"))

        cursor.execute("""
            SELECT COUNT(*)
            FROM productos
            WHERE id_unidad = %s AND activo = 1
        """, (id_unidad,))
        productos_ligados = cursor.fetchone()[0]

        if productos_ligados > 0:
            cursor.close()
            conn.close()
            flash("No se puede dar de baja la unidad porque tiene productos activos relacionados.")
            return redirect(url_for("unidades"))

        cursor.execute("""
            UPDATE unidades_medida
            SET activo = 0
            WHERE id_unidad = %s
        """, (id_unidad,))

        conn.commit()
        cursor.close()
        conn.close()

        flash("Unidad dada de baja correctamente.")
        return redirect(url_for("unidades"))

    except Exception as e:
        return f"Error al dar de baja unidad: {e}"



# ==========================================
# HISTORIAL DE VENTAS
# ==========================================
@app.route("/ventas")
@login_requerido
def ventas():
    try:
        buscar = request.args.get("buscar", "").strip()

        conn = get_connection()
        cursor = conn.cursor()

        if buscar:
            if buscar.isdigit():
                cursor.execute("""
                    SELECT
                        v.id_venta,
                        v.folio,
                        v.fecha_hora,
                        u.nombre,
                        v.total,
                        v.efectivo_recibido,
                        v.cambio,
                        v.estado
                    FROM ventas v
                    INNER JOIN usuarios u ON v.id_usuario = u.id_usuario
                    WHERE v.id_venta = %s
                       OR v.folio LIKE %s
                       OR u.nombre LIKE %s
                    ORDER BY v.fecha_hora DESC
                """, (int(buscar), f"%{buscar}%", f"%{buscar}%"))
            else:
                cursor.execute("""
                    SELECT
                        v.id_venta,
                        v.folio,
                        v.fecha_hora,
                        u.nombre,
                        v.total,
                        v.efectivo_recibido,
                        v.cambio,
                        v.estado
                    FROM ventas v
                    INNER JOIN usuarios u ON v.id_usuario = u.id_usuario
                    WHERE v.folio LIKE %s
                       OR u.nombre LIKE %s
                       OR v.estado LIKE %s
                    ORDER BY v.fecha_hora DESC
                """, (f"%{buscar}%", f"%{buscar}%", f"%{buscar}%"))
        else:
            cursor.execute("""
                SELECT
                    v.id_venta,
                    v.folio,
                    v.fecha_hora,
                    u.nombre,
                    v.total,
                    v.efectivo_recibido,
                    v.cambio,
                    v.estado
                FROM ventas v
                INNER JOIN usuarios u ON v.id_usuario = u.id_usuario
                ORDER BY v.fecha_hora DESC
                LIMIT 100
            """)

        lista_ventas = cursor.fetchall()

        if buscar and len(lista_ventas) == 0:
            flash(f"No se encontraron ventas para la búsqueda: '{buscar}'")

        cursor.close()
        conn.close()

        return render_template("ventas.html", ventas=lista_ventas, buscar=buscar)

    except Exception as e:
        return f"Error al cargar ventas: {e}"


@app.route("/detalle_venta/<int:id_venta>")
@login_requerido
def detalle_venta(id_venta):
    try:
        conn = get_connection()
        cursor = conn.cursor()

        cursor.execute("""
            SELECT
                v.id_venta,
                v.folio,
                v.fecha_hora,
                u.nombre,
                v.total,
                v.efectivo_recibido,
                v.cambio,
                v.estado,
                v.observaciones
            FROM ventas v
            INNER JOIN usuarios u ON v.id_usuario = u.id_usuario
            WHERE v.id_venta = %s
        """, (id_venta,))
        venta = cursor.fetchone()

        if not venta:
            cursor.close()
            conn.close()
            flash("La venta no existe.")
            return redirect(url_for("ventas"))

        cursor.execute("""
            SELECT
                dv.id_detalle_venta,
                p.nombre,
                p.codigo_barras,
                dv.cantidad,
                dv.precio_unitario,
                dv.subtotal
            FROM detalle_venta dv
            INNER JOIN productos p ON dv.id_producto = p.id_producto
            WHERE dv.id_venta = %s
            ORDER BY dv.id_detalle_venta
        """, (id_venta,))
        detalles = cursor.fetchall()

        cursor.close()
        conn.close()

        return render_template("detalle_venta.html", venta=venta, detalles=detalles)

    except Exception as e:
        return f"Error al cargar detalle de venta: {e}"


@app.route("/confirmar_cancelar_venta/<int:id_venta>")
@login_requerido
def confirmar_cancelar_venta(id_venta):
    try:
        conn = get_connection()
        cursor = conn.cursor()

        cursor.execute("""
            SELECT
                v.id_venta,
                v.folio,
                v.fecha_hora,
                u.nombre,
                v.total,
                v.efectivo_recibido,
                v.cambio,
                v.estado
            FROM ventas v
            INNER JOIN usuarios u ON v.id_usuario = u.id_usuario
            WHERE v.id_venta = %s
        """, (id_venta,))
        venta = cursor.fetchone()

        if not venta:
            cursor.close()
            conn.close()
            flash("La venta no existe.")
            return redirect(url_for("ventas"))

        cursor.execute("""
            SELECT
                p.nombre,
                p.codigo_barras,
                dv.cantidad,
                dv.precio_unitario,
                dv.subtotal
            FROM detalle_venta dv
            INNER JOIN productos p ON dv.id_producto = p.id_producto
            WHERE dv.id_venta = %s
        """, (id_venta,))
        detalles = cursor.fetchall()

        cursor.close()
        conn.close()

        return render_template("confirmar_cancelar_venta.html", venta=venta, detalles=detalles)

    except Exception as e:
        return f"Error al cargar confirmación de cancelación: {e}"


@app.route("/cancelar_venta/<int:id_venta>", methods=["POST"])
@login_requerido
def cancelar_venta(id_venta):
    conn = None
    cursor = None
    try:
        conn = get_connection()
        cursor = conn.cursor()

        cursor.execute("""
            SELECT id_venta, folio, estado
            FROM ventas
            WHERE id_venta = %s
        """, (id_venta,))
        venta = cursor.fetchone()

        if not venta:
            flash("La venta no existe.")
            return redirect(url_for("ventas"))

        if venta[2] != "completada":
            flash(f"Solo se pueden cancelar ventas completadas (estado actual: {venta[2]}).")
            return redirect(url_for("ventas"))

        cursor.execute("""
            SELECT id_tipo_movimiento
            FROM tipos_movimiento
            WHERE nombre = 'Cancelación de venta'
            LIMIT 1
        """)
        tipo_cancelacion = cursor.fetchone()

        if not tipo_cancelacion:
            flash("No existe el tipo de movimiento 'Cancelación de venta'.")
            return redirect(url_for("ventas"))

        id_tipo_cancelacion = tipo_cancelacion[0]

        cursor.execute("""
            SELECT id_producto, cantidad
            FROM detalle_venta
            WHERE id_venta = %s
        """, (id_venta,))
        detalles = cursor.fetchall()

        for d in detalles:
            cursor.execute("""
                INSERT INTO movimientos_inventario (
                    id_producto, id_tipo_movimiento, cantidad,
                    referencia, id_venta, observaciones
                )
                VALUES (%s, %s, %s, %s, %s, %s)
            """, (
                d[0], id_tipo_cancelacion, d[1],
                venta[1], id_venta, "Entrada por cancelación de venta"
            ))

        cursor.execute("""
            UPDATE ventas
            SET estado = 'cancelada',
                observaciones = 'Venta cancelada desde historial'
            WHERE id_venta = %s
        """, (id_venta,))

        conn.commit()
        flash("Venta cancelada correctamente. El stock fue regresado al inventario.")
        return redirect(url_for("ventas"))

    except Exception as e:
        if conn is not None:
            try:
                conn.rollback()
            except Exception:
                pass
        flash(f"Error al cancelar venta: {e}")
        return redirect(url_for("ventas"))
    finally:
        if cursor is not None:
            try:
                cursor.close()
            except Exception:
                pass
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass



# ==========================================
# CORTE DE CAJA (REPORTE DE VENTAS)
# ==========================================
@app.route("/corte_caja")
@login_requerido
@admin_requerido
def corte_caja():
    conn = None
    cursor = None
    try:
        periodo = request.args.get("periodo", "dia").strip().lower()
        desde = request.args.get("desde", "").strip()
        hasta = request.args.get("hasta", "").strip()

        # Filtro de fechas reutilizable. Un rango personalizado (desde/hasta)
        # tiene prioridad sobre el 'periodo'. 'params_fecha' alimenta los %s.
        rango_activo = bool(desde and hasta)
        if rango_activo:
            filtro_fecha = "fecha_hora >= %s AND fecha_hora < %s + INTERVAL 1 DAY"
            params_fecha = [desde, hasta]
            etiqueta = f"Del {desde} al {hasta}"
        elif periodo == "semana":
            filtro_fecha = "YEARWEEK(fecha_hora, 1) = YEARWEEK(CURDATE(), 1)"
            params_fecha = []
            etiqueta = "Esta semana"
        elif periodo == "mes":
            filtro_fecha = "YEAR(fecha_hora) = YEAR(CURDATE()) AND MONTH(fecha_hora) = MONTH(CURDATE())"
            params_fecha = []
            etiqueta = "Este mes"
        else:
            periodo = "dia"
            filtro_fecha = "DATE(fecha_hora) = CURDATE()"
            params_fecha = []
            etiqueta = "Hoy"

        # En las consultas con alias de tabla la columna se llama v.fecha_hora.
        filtro_v = filtro_fecha.replace("fecha_hora", "v.fecha_hora")

        conn = get_connection()
        cursor = conn.cursor()

        # 1) Totales de ventas completadas
        cursor.execute(f"""
            SELECT COUNT(*), COALESCE(SUM(total), 0),
                   COALESCE(SUM(efectivo_recibido), 0), COALESCE(SUM(cambio), 0)
            FROM ventas
            WHERE estado = 'completada' AND {filtro_fecha}
        """, params_fecha)
        num_ventas, total_vendido, total_efectivo, total_cambio = cursor.fetchone()

        # 2) Ventas canceladas en el periodo
        cursor.execute(f"""
            SELECT COUNT(*), COALESCE(SUM(total), 0)
            FROM ventas
            WHERE estado = 'cancelada' AND {filtro_fecha}
        """, params_fecha)
        num_canceladas, total_canceladas = cursor.fetchone()

        # 3) Desglose por método de pago
        cursor.execute(f"""
            SELECT mp.nombre, COUNT(*), COALESCE(SUM(v.total), 0)
            FROM ventas v
            INNER JOIN metodos_pago mp ON v.id_metodo_pago = mp.id_metodo_pago
            WHERE v.estado = 'completada' AND {filtro_v}
            GROUP BY mp.id_metodo_pago, mp.nombre
            ORDER BY 3 DESC
        """, params_fecha)
        por_metodo = cursor.fetchall()

        # 4) Desglose por cajero
        cursor.execute(f"""
            SELECT u.nombre, COUNT(*), COALESCE(SUM(v.total), 0)
            FROM ventas v
            INNER JOIN usuarios u ON v.id_usuario = u.id_usuario
            WHERE v.estado = 'completada' AND {filtro_v}
            GROUP BY u.id_usuario, u.nombre
            ORDER BY 3 DESC
        """, params_fecha)
        por_cajero = cursor.fetchall()

        # 5) Productos más vendidos
        cursor.execute(f"""
            SELECT p.nombre, p.codigo_barras,
                   COALESCE(SUM(dv.cantidad), 0) AS unidades,
                   COALESCE(SUM(dv.subtotal), 0) AS importe
            FROM detalle_venta dv
            INNER JOIN ventas v ON dv.id_venta = v.id_venta
            INNER JOIN productos p ON dv.id_producto = p.id_producto
            WHERE v.estado = 'completada' AND {filtro_v}
            GROUP BY p.id_producto, p.nombre, p.codigo_barras
            ORDER BY unidades DESC
            LIMIT 10
        """, params_fecha)
        mas_vendidos = cursor.fetchall()

        # 6) Productos menos vendidos (incluye activos sin ventas en el periodo)
        cursor.execute(f"""
            SELECT p.nombre, p.codigo_barras, COALESCE(t.unidades, 0) AS unidades
            FROM productos p
            LEFT JOIN (
                SELECT dv.id_producto, SUM(dv.cantidad) AS unidades
                FROM detalle_venta dv
                INNER JOIN ventas v ON dv.id_venta = v.id_venta
                WHERE v.estado = 'completada' AND {filtro_v}
                GROUP BY dv.id_producto
            ) t ON p.id_producto = t.id_producto
            WHERE p.activo = 1
            ORDER BY unidades ASC, p.nombre ASC
            LIMIT 10
        """, params_fecha)
        menos_vendidos = cursor.fetchall()

        # 7) Alertas de bajo stock (stock actual, no depende del periodo)
        cursor.execute("""
            SELECT p.nombre, p.codigo_barras,
                   COALESCE(vs.stock_actual, 0) AS stock_actual, p.stock_minimo
            FROM productos p
            LEFT JOIN vw_stock_productos vs ON p.id_producto = vs.id_producto
            WHERE p.activo = 1
              AND COALESCE(vs.stock_actual, 0) <= p.stock_minimo
            ORDER BY stock_actual ASC, p.nombre ASC
        """)
        bajo_stock = cursor.fetchall()

        cursor.close()
        conn.close()

        return render_template(
            "corte_caja.html",
            periodo=periodo,
            rango_activo=rango_activo,
            desde=desde,
            hasta=hasta,
            etiqueta=etiqueta,
            num_ventas=num_ventas,
            total_vendido=total_vendido,
            total_efectivo=total_efectivo,
            total_cambio=total_cambio,
            num_canceladas=num_canceladas,
            total_canceladas=total_canceladas,
            por_metodo=por_metodo,
            por_cajero=por_cajero,
            mas_vendidos=mas_vendidos,
            menos_vendidos=menos_vendidos,
            bajo_stock=bajo_stock,
        )

    except Exception as e:
        flash(f"Error al generar el corte de caja: {e}")
        return redirect(url_for("inicio"))
    finally:
        if cursor is not None:
            try:
                cursor.close()
            except Exception:
                pass
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


# ==========================================
# USUARIOS
# ==========================================
@app.route("/usuarios")
@login_requerido
@admin_requerido
def usuarios():
    try:
        buscar = request.args.get("buscar", "").strip()

        conn = get_connection()
        cursor = conn.cursor()

        if buscar:
            if buscar.isdigit():
                cursor.execute("""
                    SELECT id_usuario, nombre, usuario, rol, activo, fecha_registro
                    FROM usuarios
                    WHERE id_usuario = %s
                       OR nombre LIKE %s
                       OR usuario LIKE %s
                       OR rol LIKE %s
                    ORDER BY id_usuario
                """, (int(buscar), f"%{buscar}%", f"%{buscar}%", f"%{buscar}%"))
            else:
                cursor.execute("""
                    SELECT id_usuario, nombre, usuario, rol, activo, fecha_registro
                    FROM usuarios
                    WHERE nombre LIKE %s
                       OR usuario LIKE %s
                       OR rol LIKE %s
                    ORDER BY id_usuario
                """, (f"%{buscar}%", f"%{buscar}%", f"%{buscar}%"))
        else:
            cursor.execute("""
                SELECT id_usuario, nombre, usuario, rol, activo, fecha_registro
                FROM usuarios
                ORDER BY id_usuario
            """)

        lista_usuarios = cursor.fetchall()

        if buscar and len(lista_usuarios) == 0:
            flash(f"No se encontraron usuarios para la búsqueda: '{buscar}'")

        cursor.close()
        conn.close()

        return render_template("usuarios.html", usuarios=lista_usuarios, buscar=buscar)

    except Exception as e:
        return f"Error al cargar usuarios: {e}"


@app.route("/nuevo_usuario", methods=["GET", "POST"])
@login_requerido
@admin_requerido
def nuevo_usuario():
    try:
        if request.method == "POST":
            nombre = request.form["nombre"].strip()
            usuario = request.form["usuario"].strip().lower()
            contrasena = request.form["contrasena"].strip()
            rol = request.form["rol"].strip()
            activo = request.form["activo"]

            if not nombre or not usuario or not contrasena:
                flash("Nombre, usuario y contraseña son obligatorios.")
                return redirect(url_for("nuevo_usuario"))

            if rol not in ["admin", "cajero"]:
                flash("El rol seleccionado no es válido.")
                return redirect(url_for("nuevo_usuario"))

            conn = get_connection()
            cursor = conn.cursor()

            cursor.execute("""
                SELECT id_usuario
                FROM usuarios
                WHERE usuario = %s
                LIMIT 1
            """, (usuario,))
            repetido = cursor.fetchone()

            if repetido:
                cursor.close()
                conn.close()
                flash("Ya existe un usuario registrado con ese nombre de usuario.")
                return redirect(url_for("nuevo_usuario"))

            cursor.execute("""
                INSERT INTO usuarios (nombre, usuario, contrasena, rol, activo)
                VALUES (%s, %s, %s, %s, %s)
            """, (nombre, usuario, contrasena, rol, activo))

            conn.commit()
            cursor.close()
            conn.close()

            flash("Usuario registrado correctamente.")
            return redirect(url_for("usuarios"))

        return render_template("nuevo_usuario.html")

    except Exception as e:
        return f"Error al registrar usuario: {e}"


@app.route("/editar_usuario/<int:id_usuario>", methods=["GET", "POST"])
@login_requerido
@admin_requerido
def editar_usuario(id_usuario):
    try:
        conn = get_connection()
        cursor = conn.cursor()

        cursor.execute("""
            SELECT id_usuario, nombre, usuario, rol, activo
            FROM usuarios
            WHERE id_usuario = %s
        """, (id_usuario,))
        usuario_db = cursor.fetchone()

        if not usuario_db:
            cursor.close()
            conn.close()
            flash("El usuario no existe.")
            return redirect(url_for("usuarios"))

        if request.method == "POST":
            nombre = request.form["nombre"].strip()
            usuario = request.form["usuario"].strip().lower()
            contrasena = request.form["contrasena"].strip()
            rol = request.form["rol"].strip()
            activo = request.form["activo"]

            if not nombre or not usuario:
                flash("Nombre y usuario son obligatorios.")
                return redirect(url_for("editar_usuario", id_usuario=id_usuario))

            if rol not in ["admin", "cajero"]:
                flash("El rol seleccionado no es válido.")
                return redirect(url_for("editar_usuario", id_usuario=id_usuario))

            cursor.execute("""
                SELECT id_usuario
                FROM usuarios
                WHERE usuario = %s AND id_usuario <> %s
                LIMIT 1
            """, (usuario, id_usuario))
            repetido = cursor.fetchone()

            if repetido:
                flash("Ya existe otro usuario con ese nombre de usuario.")
                return redirect(url_for("editar_usuario", id_usuario=id_usuario))

            # Evitar que el propio usuario se desactive a sí mismo
            if int(session.get("id_usuario", 0)) == int(id_usuario) and activo == "0":
                flash("No puedes desactivar tu propio usuario mientras estás conectado.")
                return redirect(url_for("editar_usuario", id_usuario=id_usuario))

            # Evitar dejar el sistema sin administradores activos
            if usuario_db[3] == "admin" and (rol != "admin" or activo == "0"):
                cursor.execute("""
                    SELECT COUNT(*)
                    FROM usuarios
                    WHERE rol = 'admin'
                      AND activo = 1
                      AND id_usuario <> %s
                """, (id_usuario,))
                otros_admin = cursor.fetchone()[0]

                if otros_admin == 0:
                    flash("No se puede quitar o desactivar el último administrador activo.")
                    return redirect(url_for("editar_usuario", id_usuario=id_usuario))

            if contrasena:
                cursor.execute("""
                    UPDATE usuarios
                    SET nombre = %s,
                        usuario = %s,
                        contrasena = %s,
                        rol = %s,
                        activo = %s
                    WHERE id_usuario = %s
                """, (nombre, usuario, contrasena, rol, activo, id_usuario))
            else:
                cursor.execute("""
                    UPDATE usuarios
                    SET nombre = %s,
                        usuario = %s,
                        rol = %s,
                        activo = %s
                    WHERE id_usuario = %s
                """, (nombre, usuario, rol, activo, id_usuario))

            conn.commit()
            cursor.close()
            conn.close()

            flash("Usuario actualizado correctamente.")
            return redirect(url_for("usuarios"))

        cursor.close()
        conn.close()

        return render_template("editar_usuario.html", usuario_db=usuario_db)

    except Exception as e:
        return f"Error al editar usuario: {e}"


@app.route("/confirmar_eliminar_usuario/<int:id_usuario>")
@login_requerido
@admin_requerido
def confirmar_eliminar_usuario(id_usuario):
    try:
        conn = get_connection()
        cursor = conn.cursor()

        cursor.execute("""
            SELECT id_usuario, nombre, usuario, rol, activo, fecha_registro
            FROM usuarios
            WHERE id_usuario = %s
        """, (id_usuario,))
        usuario_db = cursor.fetchone()

        cursor.close()
        conn.close()

        if not usuario_db:
            flash("El usuario no existe.")
            return redirect(url_for("usuarios"))

        return render_template("confirmar_eliminar_usuario.html", usuario_db=usuario_db)

    except Exception as e:
        return f"Error al cargar confirmación de usuario: {e}"


@app.route("/eliminar_usuario/<int:id_usuario>", methods=["POST"])
@login_requerido
@admin_requerido
def eliminar_usuario(id_usuario):
    try:
        if int(session.get("id_usuario", 0)) == int(id_usuario):
            flash("No puedes dar de baja tu propio usuario mientras estás conectado.")
            return redirect(url_for("usuarios"))

        conn = get_connection()
        cursor = conn.cursor()

        cursor.execute("""
            SELECT id_usuario, rol, activo
            FROM usuarios
            WHERE id_usuario = %s
        """, (id_usuario,))
        usuario_db = cursor.fetchone()

        if not usuario_db:
            cursor.close()
            conn.close()
            flash("El usuario no existe.")
            return redirect(url_for("usuarios"))

        if usuario_db[1] == "admin" and usuario_db[2] == 1:
            cursor.execute("""
                SELECT COUNT(*)
                FROM usuarios
                WHERE rol = 'admin'
                  AND activo = 1
                  AND id_usuario <> %s
            """, (id_usuario,))
            otros_admin = cursor.fetchone()[0]

            if otros_admin == 0:
                cursor.close()
                conn.close()
                flash("No se puede dar de baja el último administrador activo.")
                return redirect(url_for("usuarios"))

        cursor.execute("""
            UPDATE usuarios
            SET activo = 0
            WHERE id_usuario = %s
        """, (id_usuario,))

        conn.commit()
        cursor.close()
        conn.close()

        flash("Usuario dado de baja correctamente.")
        return redirect(url_for("usuarios"))

    except Exception as e:
        return f"Error al dar de baja usuario: {e}"


# ==========================================
# EJECUCIÓN
# ==========================================
if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)