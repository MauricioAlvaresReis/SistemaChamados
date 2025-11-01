const express = require('express');
const bodyParser = require('body-parser');
const path = require('path');
const sqlite3 = require('sqlite3').verbose();
const bcrypt = require('bcryptjs');
const session = require('express-session');
const SQLiteStore = require('connect-sqlite3')(session);

const app = express();
const port = 3000;
const saltRounds = 10;

app.use(bodyParser.urlencoded({ extended: false }));
app.use(bodyParser.json());
app.use(express.static(path.join(__dirname, 'public')));
app.set('view engine', 'ejs');

app.use(session({
  store: new SQLiteStore({ db: 'sessions.db', dir: './data' }),
  secret: 'aD8$F9x!2@bL#1qZ%rN7t',
  resave: false,
  saveUninitialized: false,
}));


const db = new sqlite3.Database('./database.db', (err) => {
    if (err) {
        // Se houver um erro na conexão, pare o servidor e avise
        console.error('❌ ERRO ao conectar ao banco de dados:', err.message);
        return; // Sai da função, impedindo o resto do código de rodar
    }

    console.log('✅ Conectado ao banco SQLite: database.db');

  // Tabela dos ususarios 
  db.serialize(() => {
  db.run(`
    CREATE TABLE IF NOT EXISTS usuarios (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      nome TEXT NOT NULL,
      email TEXT UNIQUE NOT NULL,
      senha TEXT NOT NULL,
      tipo TEXT NOT NULL CHECK(tipo IN ('usuario','tecnico','admin'))
    )
  `);

  db.run(`
    CREATE TABLE IF NOT EXISTS chamados (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      titulo TEXT NOT NULL,
      descricao TEXT,
      status TEXT NOT NULL CHECK(status IN ('aberto','em andamento','fechado')) DEFAULT 'aberto',
      dataCriacao TEXT NOT NULL,
      usuarioId INTEGER NOT NULL,
      tecnicoId INTEGER,
      FOREIGN KEY(usuarioId) REFERENCES usuarios(id),
      FOREIGN KEY(tecnicoId) REFERENCES usuarios(id)
    )
  `);

  db.run(`
    CREATE TABLE IF NOT EXISTS comentarios (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      texto TEXT NOT NULL,
      data TEXT NOT NULL,
      chamadoId INTEGER NOT NULL,
      usuarioId INTEGER NOT NULL,
      FOREIGN KEY(chamadoId) REFERENCES chamados(id),
      FOREIGN KEY(usuarioId) REFERENCES usuarios(id)
    )
  `);

  // Cria um admin inicial se não existir
  db.get("SELECT COUNT(*) AS cnt FROM usuarios WHERE tipo = 'admin'", (err, row) => {
    if (err) return console.error(err);
    if (row.cnt === 0) {
      const defaultAdminPass = 'admin123'; // troque depois
      bcrypt.hash(defaultAdminPass, saltRounds, (err, hash) => {
        if (err) return console.error(err);
        db.run('INSERT OR IGNORE INTO usuarios (nome, email, senha, tipo) VALUES (?, ?, ?, ?)',
          ['Administrador', 'admin@local', hash, 'admin'], (err) => {
            if (err) console.error('Erro criando admin inicial:', err.message);
            else console.log('Admin inicial criado -> email: admin@local / senha:', defaultAdminPass);
          });
      });
    }
  });
});

// ------------- Middlewares ----------------
function checkAuth(req, res, next) {
  if (req.session.user) return next();
  res.redirect('/');
}

function requireRole(role) {
  return (req, res, next) => {
    if (!req.session.user) return res.redirect('/');
    if (req.session.user.tipo === role || req.session.user.tipo === 'admin') return next();
    return res.status(403).send('Acesso negado');
  };
}

// Expor usuário para views
app.use((req, res, next) => {
  res.locals.user = req.session.user || null;
  next();
});

// Rota para tela de login
app.get('/', (req, res) => {
  if (req.session.user) return res.redirect('/dashboard');
  res.render('login', { error: null });
});

app.post('/login', (req, res) => {
  const { email, senha } = req.body;
  db.get('SELECT * FROM usuarios WHERE email = ?', [email], (err, user) => {
    if (err) return res.render('login', { error: 'Erro no banco' });
    if (!user) return res.render('login', { error: 'Usuário ou senha incorretos' });

    bcrypt.compare(senha, user.senha, (err, ok) => {
      if (err) return res.render('login', { error: 'Erro ao verificar senha' });
      if (!ok) return res.render('login', { error: 'Usuário ou senha incorretos' });

      // login bem-sucedido: guardar dados essenciais na sessão
      req.session.user = { id: user.id, nome: user.nome, email: user.email, tipo: user.tipo };
      res.redirect('/dashboard');
    });
  });
});

app.get('/logout', (req, res) => {
  req.session.destroy(() => res.redirect('/'));
});

// Dashboard (tela de chamados)
app.get('/dashboard', checkAuth, (req, res) => {
  const user = req.session.user;
  // Comum vê só os seus; tecnico e admin veem todos
  if (user.tipo === 'usuario') {
    db.all('SELECT c.*, u.nome AS usuarioNome, t.nome AS tecnicoNome FROM chamados c LEFT JOIN usuarios u ON c.usuarioId = u.id LEFT JOIN usuarios t ON c.tecnicoId = t.id WHERE c.usuarioId = ? ORDER BY datetime(c.dataCriacao) DESC', [user.id], (err, rows) => {
      if (err) return res.send('Erro ao buscar chamados');
      res.render('dashboard', { chamados: rows });
    });
  } else {
    db.all('SELECT c.*, u.nome AS usuarioNome, t.nome AS tecnicoNome FROM chamados c LEFT JOIN usuarios u ON c.usuarioId = u.id LEFT JOIN usuarios t ON c.tecnicoId = t.id ORDER BY datetime(c.dataCriacao) DESC', [], (err, rows) => {
      if (err) return res.send('Erro ao buscar chamados');
      res.render('dashboard', { chamados: rows });
    });
  }
});

// Mostrar formulário para criar chamado
app.get('/chamado/novo', checkAuth, (req, res) => {
  res.render('chamado', { chamado: null, usuarios: [] });
});

// Criar chamado
app.post('/chamado', checkAuth, (req, res) => {
  const { titulo, descricao } = req.body;
  const dataCriacao = new Date().toISOString();
  const usuarioId = req.session.user.id;
  db.run('INSERT INTO chamados (titulo, descricao, status, dataCriacao, usuarioId) VALUES (?, ?, ?, ?, ?)',
    [titulo, descricao, 'aberto', dataCriacao, usuarioId], function(err) {
      if (err) return res.send('Erro ao criar chamado');
      res.redirect('/dashboard');
    });
});

// Ver detalhes do chamado + comentários
app.get('/chamado/:id', checkAuth, (req, res) => {
  const id = req.params.id;
  db.get('SELECT c.*, u.nome AS usuarioNome, t.nome AS tecnicoNome FROM chamados c LEFT JOIN usuarios u ON c.usuarioId = u.id LEFT JOIN usuarios t ON c.tecnicoId = t.id WHERE c.id = ?', [id], (err, chamado) => {
    if (err || !chamado) return res.send('Chamado não encontrado');
    db.all('SELECT cm.*, u.nome AS autor FROM comentarios cm JOIN usuarios u ON cm.usuarioId = u.id WHERE cm.chamadoId = ? ORDER BY datetime(cm.data) ASC', [id], (err, comentarios) => {
      if (err) return res.send('Erro ao buscar comentários');
      // lista de tecnicos para atribuição
      db.all("SELECT id, nome FROM usuarios WHERE tipo = 'tecnico' OR tipo = 'admin'", [], (err, tecnicos) => {
        if (err) tecnicos = [];
        res.render('chamado', { chamado, comentarios, tecnicos });
      });
    });
  });
});

// Comentar em um chamado
app.post('/chamado/:id/comentar', checkAuth, (req, res) => {
  const texto = req.body.texto;
  const chamadoId = req.params.id;
  const usuarioId = req.session.user.id;
  const data = new Date().toISOString();
  db.run('INSERT INTO comentarios (texto, data, chamadoId, usuarioId) VALUES (?, ?, ?, ?)', [texto, data, chamadoId, usuarioId], (err) => {
    if (err) return res.send('Erro ao inserir comentário');
    res.redirect(`/chamado/${chamadoId}`);
  });
});

// Atribuir tecnico (qualquer tecnico ou admin pode atribuir a si mesmo ou admin atribuir)
app.post('/chamado/:id/atribuir', checkAuth, (req, res) => {
  const chamadoId = req.params.id;
  const tecnicoId = req.body.tecnicoId || req.session.user.id; // se não enviar, usa o próprio
  // só tecnico ou admin podem atribuir (ou admin pode atribuir qualquer um)
  const user = req.session.user;
  if (user.tipo === 'usuario') return res.status(403).send('Acesso negado');

  // Se usuario é tecnico, só pode atribuir-se a si (por segurança opcional)
  if (user.tipo === 'tecnico' && parseInt(tecnicoId) !== user.id) return res.status(403).send('Técnico só pode se atribuir a si mesmo');

  db.run('UPDATE chamados SET tecnicoId = ?, status = ? WHERE id = ?', [tecnicoId, 'em andamento', chamadoId], (err) => {
    if (err) return res.send('Erro ao atribuir técnico');
    res.redirect(`/chamado/${chamadoId}`);
  });
});

// Atualizar/fechar chamado (título/descrição/status) - tecnicos e admins
app.post('/chamado/:id/atualizar', checkAuth, (req, res) => {
  const user = req.session.user;
  if (user.tipo === 'usuario') return res.status(403).send('Acesso negado');

  const id = req.params.id;
  const { titulo, descricao, status } = req.body;
  db.run('UPDATE chamados SET titulo = ?, descricao = ?, status = ? WHERE id = ?', [titulo, descricao, status, id], (err) => {
    if (err) return res.send('Erro ao atualizar chamado');
    res.redirect(`/chamado/${id}`);
  });
});

// --------- Rotas de administração de usuários (apenas admin) ----------
app.get('/admin/users', [checkAuth, requireRole('admin')], (req, res) => {
  db.all('SELECT id, nome, email, tipo FROM usuarios ORDER BY nome', [], (err, users) => {
    if (err) return res.send('Erro ao buscar usuários');
    res.render('usuarios', { usuarios: users });
  });
});

app.get('/admin/users/novo', [checkAuth, requireRole('admin')], (req, res) => {
  res.render('usuario_form', { usuario: null, error: null });
});

app.post('/admin/users', [checkAuth, requireRole('admin')], (req, res) => {
  const { nome, email, senha, tipo } = req.body;
  bcrypt.hash(senha, saltRounds, (err, hash) => {
    if (err) return res.render('usuario_form', { usuario: null, error: 'Erro ao hashear senha' });
    db.run('INSERT INTO usuarios (nome, email, senha, tipo) VALUES (?, ?, ?, ?)', [nome, email, hash, tipo], (err) => {
      if (err) return res.render('usuario_form', { usuario: null, error: 'Erro ao criar usuário (email talvez duplicado)' });
      res.redirect('/admin/users');
    });
  });
});

app.get('/admin/users/:id/editar', [checkAuth, requireRole('admin')], (req, res) => {
  const id = req.params.id;
  db.get('SELECT id, nome, email, tipo FROM usuarios WHERE id = ?', [id], (err, u) => {
    if (err || !u) return res.send('Usuário não encontrado');
    res.render('usuario_form', { usuario: u, error: null });
  });
});

app.post('/admin/users/:id/editar', [checkAuth, requireRole('admin')], (req, res) => {
  const id = req.params.id;
  const { nome, email, senha, tipo } = req.body;
  if (senha && senha.trim() !== '') {
    bcrypt.hash(senha, saltRounds, (err, hash) => {
      if (err) return res.send('Erro ao hashear senha');
      db.run('UPDATE usuarios SET nome = ?, email = ?, senha = ?, tipo = ? WHERE id = ?', [nome, email, hash, tipo, id], (err) => {
        if (err) return res.send('Erro ao atualizar usuário');
        res.redirect('/admin/users');
      });
    });
  } else {
    db.run('UPDATE usuarios SET nome = ?, email = ?, tipo = ? WHERE id = ?', [nome, email, tipo, id], (err) => {
      if (err) return res.send('Erro ao atualizar usuário');
      res.redirect('/admin/users');
    });
  }
});

app.post('/admin/users/:id/remover', [checkAuth, requireRole('admin')], (req, res) => {
  const id = req.params.id;
  db.run('DELETE FROM usuarios WHERE id = ?', [id], (err) => {
    if (err) return res.send('Erro ao remover usuário');
    res.redirect('/admin/users');
  });
});

// 404 simples
app.use((req, res) => {
  res.status(404).send('Página não encontrada');
});

app.listen(port, () => console.log(`Servidor rodando em http://localhost:${port}`))});
