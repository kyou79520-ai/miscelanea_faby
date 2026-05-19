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
                return redirect(url_for('agregar_al_carrito', id_producto=producto_exacto[0]))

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

@app.route("/agregar_al_carrito/<int:id_producto>", methods=["GET", "POST"])
@login_requerido
def agregar_al_carrito(id_producto):
    try:
        conn = get_connection()
        cursor = conn.cursor()

        cursor.execute("""
            SELECT p.id_producto, p.nombre, p.precio_venta, COALESCE(vs.stock_actual, 0) AS stock_actual
            FROM productos p
            LEFT JOIN vw_stock_productos vs ON p.id_producto = vs.id_producto
            WHERE p.id_producto = %s AND p.activo = 1
        """, (id_producto,))

        producto = cursor.fetchone()
        cursor.close()
        conn.close()

        if not producto:
            session["mensaje"] = "Producto no encontrado."
            return redirect(url_for("pos"))

        carrito = obtener_carrito()
        id_str = str(id_producto)
        cantidad_actual = float(carrito.get(id_str, 0))
        stock_actual = float(producto[3])

        if cantidad_actual + 1 > stock_actual:
            session["mensaje"] = f"No hay suficiente stock para {producto[1]}."
            return redirect(url_for("pos"))

        carrito[id_str] = cantidad_actual + 1
        session["carrito"] = carrito
        session["mensaje"] = f"Se agregó {producto[1]} al carrito."

        return redirect(url_for("pos"))
    except Exception as e:
        return f"Error al agregar al carrito: {e}"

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
    try:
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

        if efectivo_valor < float(total):
            session["mensaje"] = "El efectivo recibido no alcanza para pagar la venta."
            return redirect(url_for("pos"))

        cambio = efectivo_valor - float(total)

        conn = get_connection()
        cursor = conn.cursor()

        cursor.execute("SELECT id_metodo_pago FROM metodos_pago WHERE nombre = 'Efectivo' LIMIT 1")
        metodo = cursor.fetchone()
        if not metodo:
            cursor.close()
            conn.close()
            session["mensaje"] = "No existe el método de pago 'Efectivo'."
            return redirect(url_for("pos"))
        id_metodo_pago = metodo[0]

        cursor.execute("SELECT id_tipo_movimiento FROM tipos_movimiento WHERE nombre = 'Venta' LIMIT 1")
        tipo_mov = cursor.fetchone()
        if not tipo_mov:
            cursor.close()
            conn.close()
            session["mensaje"] = "No existe el tipo de movimiento 'Venta'."
            return redirect(url_for("pos"))
        id_tipo_movimiento = tipo_mov[0]

        for item in carrito_detalle:
            if float(item["cantidad"]) > float(item["stock_actual"]):
                cursor.close()
                conn.close()
                session["mensaje"] = f"No hay suficiente stock para {item['nombre']}."
                return redirect(url_for("pos"))

        folio = "V" + datetime.now().strftime("%Y%m%d%H%M%S")

        cursor.execute("""
            INSERT INTO ventas (
                id_usuario,
                folio,
                fecha_hora,
                total,
                id_metodo_pago,
                efectivo_recibido,
                cambio,
                observaciones
            )
            VALUES (%s, %s, NOW(), %s, %s, %s, %s, %s)
        """, (
            id_usuario,
            folio,
            total,
            id_metodo_pago,
            efectivo_valor,
            cambio,
            "Venta desde POS"
        ))

        id_venta = cursor.lastrowid

        for item in carrito_detalle:
            subtotal = float(item["cantidad"]) * float(item["precio_venta"])

            cursor.execute("""
                INSERT INTO detalle_venta (
                    id_venta,
                    id_producto,
                    cantidad,
                    precio_unitario,
                    subtotal
                )
                VALUES (%s, %s, %s, %s, %s)
            """, (
                id_venta,
                item["id_producto"],
                item["cantidad"],
                item["precio_venta"],
                subtotal
            ))

            cursor.execute("""
                INSERT INTO movimientos_inventario (
                    id_producto,
                    id_tipo_movimiento,
                    cantidad,
                    referencia,
                    id_venta,
                    observaciones
                )
                VALUES (%s, %s, %s, %s, %s, %s)
            """, (
                item["id_producto"],
                id_tipo_movimiento,
                item["cantidad"],
                folio,
                id_venta,
                "Salida por venta"
            ))

        conn.commit()
        cursor.close()
        conn.close()

        session["carrito"] = {}
        flash(f"Venta realizada correctamente. Folio: {folio} | Cambio: ${cambio:.2f}")
        return redirect(url_for("detalle_venta", id_venta=id_venta))

    except Exception as e:
        session["mensaje"] = f"Error al finalizar venta: {e}"
        return redirect(url_for("pos"))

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
                SELECT vs.id_producto, vs.nombre, vs.codigo_barras, vs.stock_actual
                FROM vw_stock_productos vs
                INNER JOIN productos p ON vs.id_producto = p.id_producto
                WHERE p.activo = 1
                  AND (vs.nombre LIKE %s OR vs.codigo_barras LIKE %s)
                ORDER BY vs.id_producto
            """, (f"%{buscar}%", f"%{buscar}%"))
        else:
            cursor.execute("""
                SELECT vs.id_producto, vs.nombre, vs.codigo_barras, vs.stock_actual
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

            # Validar clave repetida
            cursor.execute("""
                SELECT id_producto
                FROM productos
                WHERE codigo_barras = %s
                LIMIT 1
            """, (codigo_barras,))
            existe = cursor.fetchone()

            if existe:
                flash("La clave ya existe. No se puede registrar un producto con el mismo código de barras.")

                cursor.execute("SELECT id_categoria, nombre FROM categorias WHERE activo = 1 ORDER BY nombre")
                categorias = cursor.fetchall()
                cursor.execute("SELECT id_unidad, nombre FROM unidades_medida WHERE activo = 1 ORDER BY nombre")
                unidades = cursor.fetchall()

                cursor.close()
                conn.close()

                return render_template("agregar_producto.html", categorias=categorias, unidades=unidades)

            imagen_filename = "default.png"
            file = request.files.get("imagen")

            if file and file.filename != "":
                filename = secure_filename(file.filename)
                nombre_unico = datetime.now().strftime("%Y%m%d%H%M%S_") + filename
                ruta_guardado = os.path.join(app.config["UPLOAD_FOLDER"], nombre_unico)
                file.save(ruta_guardado)
                imagen_filename = nombre_unico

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
                imagen_filename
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

# ==========================================
# MODIFICACIONES PRODUCTOS
# ==========================================
@app.route("/editar_producto/<int:id_producto>", methods=["GET", "POST"])
@login_requerido
@admin_requerido
def editar_producto(id_producto):
    try:
        conn = get_connection()
        cursor = conn.cursor()

        # Verificar que exista el producto
        cursor.execute("SELECT * FROM productos WHERE id_producto = %s", (id_producto,))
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
                    precio_venta,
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
                    precio_venta,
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
            cursor.close()
            conn.close()
            flash("La venta no existe.")
            return redirect(url_for("ventas"))

        if venta[2] == "cancelada":
            cursor.close()
            conn.close()
            flash("Esta venta ya estaba cancelada.")
            return redirect(url_for("ventas"))

        cursor.execute("""
            SELECT id_tipo_movimiento
            FROM tipos_movimiento
            WHERE nombre = 'Cancelación de venta'
            LIMIT 1
        """)
        tipo_cancelacion = cursor.fetchone()

        if not tipo_cancelacion:
            cursor.close()
            conn.close()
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
                    id_producto,
                    id_tipo_movimiento,
                    cantidad,
                    referencia,
                    id_venta,
                    observaciones
                )
                VALUES (%s, %s, %s, %s, %s, %s)
            """, (
                d[0],
                id_tipo_cancelacion,
                d[1],
                venta[1],
                id_venta,
                "Entrada por cancelación de venta"
            ))

        cursor.execute("""
            UPDATE ventas
            SET estado = 'cancelada',
                observaciones = 'Venta cancelada desde historial'
            WHERE id_venta = %s
        """, (id_venta,))

        conn.commit()
        cursor.close()
        conn.close()

        flash("Venta cancelada correctamente. El stock fue regresado al inventario.")
        return redirect(url_for("ventas"))

    except Exception as e:
        return f"Error al cancelar venta: {e}"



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