// ============================================================
// index.js — Servidor principal de la API Hybridge Blog Posts
// ============================================================

// ── 1. Variables de entorno ──────────────────────────────────
// Carga el archivo .env antes que cualquier otra cosa para que
// process.env esté disponible en todo el módulo.
require('dotenv').config({ silent: true });

// ── 2. Dependencias externas ─────────────────────────────────
const express    = require('express');
const passport   = require('passport');
const jwt        = require('jsonwebtoken');
const bcrypt     = require('bcryptjs');

const { Strategy: LocalStrategy }              = require('passport-local');
const { Strategy: JwtStrategy, ExtractJwt }    = require('passport-jwt');

const db = require('./models'); // Modelos Sequelize (User, Author, Post)

// ── 3. Configuración de Express ──────────────────────────────
const app  = express();
const PORT = process.env.PORT || 3000;

app.use(express.json());       // Parsear cuerpos JSON
app.use(passport.initialize()); // Inicializar Passport (sin sesiones)

// ── 4. Estrategias de autenticación ─────────────────────────

/**
 * Estrategia Local: valida email + contraseña en el login.
 * session: false → usamos JWT en lugar de sesiones del servidor.
 */
passport.use('local',
  new LocalStrategy(
    { usernameField: 'email', passwordField: 'password', session: false },
    async (email, password, done) => {
      try {
        const user = await db.User.findOne({ where: { email } });

        if (!user) {
          return done(null, false, { message: 'Usuario no existe' });
        }

        const passwordMatch = await bcrypt.compare(password, user.password);
        if (!passwordMatch) {
          return done(null, false, { message: 'Contraseña incorrecta' });
        }

        return done(null, user); // Autenticación exitosa
      } catch (err) {
        return done(err);
      }
    }
  )
);

/**
 * Estrategia JWT: valida el token Bearer en rutas protegidas.
 * El payload del token contiene { id } del usuario.
 */
passport.use('jwt',
  new JwtStrategy(
    {
      jwtFromRequest: ExtractJwt.fromAuthHeaderAsBearerToken(),
      secretOrKey:    process.env.JWT_SECRET,
      session:        false,
    },
    async (payload, done) => {
      try {
        const user = await db.User.findByPk(payload.id);
        if (!user) return done(null, false);
        return done(null, user);
      } catch (err) {
        return done(err, false);
      }
    }
  )
);

// ── 5. Utilidades ────────────────────────────────────────────

/**
 * asyncHandler — Wrapper para controladores async.
 * Captura errores y los delega al middleware global de errores (next).
 * Evita repetir try/catch en cada ruta.
 *
 * @param {Function} fn - Función de controlador async (req, res, next)
 */
const asyncHandler = (fn) => (req, res, next) =>
  Promise.resolve(fn(req, res, next)).catch(next);

/**
 * requireAuth — Middleware de autenticación JWT reutilizable.
 */
const requireAuth = passport.authenticate('jwt', { session: false });

// ── 6. Rutas públicas ────────────────────────────────────────

/** GET / — Bienvenida */
app.get('/', (req, res) => {
  res.json({ message: 'Bienvenido a la API de Hybridge Blog Posts' });
});

/**
 * POST /api/signup — Registro de nuevos usuarios.
 * Hashea la contraseña antes de persistirla.
 */
app.post('/api/signup', async (req, res) => {
  try {
    const { name, email, password } = req.body;

    const existingUser = await db.User.findOne({ where: { email } });
    if (existingUser) {
      return res.status(400).json({ error: 'El correo electrónico ya está en uso' });
    }

    const hash = await bcrypt.hash(password, 10);
    const user = await db.User.create({ name, email, password: hash });

    res.status(201).json({ id: user.id, email: user.email });
  } catch (e) {
    res.status(400).json({ error: e.message });
  }
});

/**
 * POST /api/login — Autenticación con email + contraseña.
 * Devuelve un JWT con expiración de 1 hora.
 */
app.post('/api/login',
  passport.authenticate('local', { session: false }),
  (req, res) => {
    const payload = { id: req.user.id };
    const token   = jwt.sign(payload, process.env.JWT_SECRET, { expiresIn: '1h' });
    res.json({ token, token_type: 'Bearer' });
  }
);

// ── 7. Rutas protegidas ──────────────────────────────────────
// Todas las rutas bajo /api/posts y /api/authors requieren JWT.

app.use('/api/posts',   requireAuth);
app.use('/api/authors', requireAuth);

/**
 * GET /api/profile — Información del usuario autenticado.
 */
app.get('/api/profile',
  requireAuth,
  (req, res) => {
    res.json({ id: req.user.id, email: req.user.email, msg: 'Acceso concedido 👋' });
  }
);

// ── 7a. Posts ────────────────────────────────────────────────

/** GET /api/posts — Lista todos los posts */
app.get('/api/posts', asyncHandler(async (req, res) => {
  const posts = await db.Post.findAll();
  res.json(posts);
}));

/** GET /api/posts/:id — Obtiene un post por ID */
app.get('/api/posts/:id', asyncHandler(async (req, res) => {
  const post = await db.Post.findByPk(req.params.id);
  if (!post) return res.status(404).json({ error: 'Post no encontrado' });
  res.json(post);
}));

/** POST /api/posts — Crea un nuevo post */
app.post('/api/posts', asyncHandler(async (req, res) => {
  const { title, content, authorId } = req.body;

  if (!title || !content || authorId === undefined) {
    return res.status(400).json({ error: 'Faltan campos requeridos: title, content o authorId' });
  }

  const author = await db.Author.findByPk(authorId);
  if (!author) return res.status(404).json({ error: 'Autor no encontrado' });

  const newPost = await db.Post.create({ title, content, authorId });
  res.status(201).json(newPost);
}));

/** PATCH /api/posts/:id — Actualiza parcialmente un post */
app.patch('/api/posts/:id', asyncHandler(async (req, res) => {
  const { title, content, authorId } = req.body;

  const post = await db.Post.findByPk(req.params.id);
  if (!post) return res.status(404).json({ error: 'Post no encontrado' });

  if (title    !== undefined) post.title   = title;
  if (content  !== undefined) post.content = content;

  if (authorId !== undefined) {
    const author = await db.Author.findByPk(authorId);
    if (!author) return res.status(404).json({ error: 'Autor no encontrado' });
    post.authorId = authorId;
  }

  await post.save();
  res.json(post);
}));

/** DELETE /api/posts/:id — Elimina un post */
app.delete('/api/posts/:id', asyncHandler(async (req, res) => {
  const post = await db.Post.findByPk(req.params.id);
  if (!post) return res.status(404).json({ error: 'Post no encontrado' });

  await post.destroy();
  res.status(204).send();
}));

// ── 7b. Autores ──────────────────────────────────────────────

/** GET /api/authors — Lista todos los autores */
app.get('/api/authors', asyncHandler(async (req, res) => {
  const authors = await db.Author.findAll();
  res.json(authors);
}));

/** GET /api/authors/:id — Obtiene un autor por ID */
app.get('/api/authors/:id', asyncHandler(async (req, res) => {
  const author = await db.Author.findByPk(req.params.id);
  if (!author) return res.status(404).json({ error: 'Autor no encontrado' });
  res.json(author);
}));

/** POST /api/authors — Crea un nuevo autor */
app.post('/api/authors', asyncHandler(async (req, res) => {
  const { name } = req.body;

  if (!name || name.trim() === '') {
    return res.status(400).json({ error: 'El nombre es requerido' });
  }

  const author = await db.Author.create({ name });
  res.status(201).json(author);
}));

/** PATCH /api/authors/:id — Actualiza parcialmente un autor */
app.patch('/api/authors/:id', asyncHandler(async (req, res) => {
  const { name } = req.body;

  const author = await db.Author.findByPk(req.params.id);
  if (!author) return res.status(404).json({ error: 'Autor no encontrado' });

  if (name !== undefined) author.name = name;
  await author.save();
  res.json(author);
}));

/** DELETE /api/authors/:id — Elimina un autor */
app.delete('/api/authors/:id', asyncHandler(async (req, res) => {
  const author = await db.Author.findByPk(req.params.id);
  if (!author) return res.status(404).json({ error: 'Autor no encontrado' });

  await author.destroy();
  res.status(204).send();
}));

// ── 8. Middlewares globales ──────────────────────────────────
// IMPORTANTE: deben registrarse después de todas las rutas.

/**
 * 404 — Ruta no encontrada.
 * Se activa cuando ninguna ruta anterior coincidió.
 */
app.use((req, res) => {
  res.status(404).json({ error: 'La ruta solicitada no existe' });
});

/**
 * 500 — Error interno del servidor.
 * Recibe errores lanzados con next(err) o por asyncHandler.
 * La firma de 4 parámetros es obligatoria para que Express
 * lo reconozca como middleware de errores.
 */
app.use((err, req, res, next) => {
  console.error('[Error en el servidor]:', err.stack);
  res.status(500).json({ error: 'Ocurrió un error interno en el servidor' });
});

// ── 9. Arranque del servidor ─────────────────────────────────
app.listen(PORT, () => {
  console.log(`Server is running on port ${PORT}`);
});