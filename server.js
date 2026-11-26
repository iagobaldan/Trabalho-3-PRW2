import express from "express";
import jwt from "jsonwebtoken";
import bcrypt from "bcryptjs";

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || "troque-este-segredo-em-producao";
const JWT_EXPIRES_IN = "1h";

app.use(express.json());

const usuarios = []; 
const alunos = [
    {
        id: 1,
        nome: "Asdrubal",
        ra: "1111",
        nota1: 8.5,
        nota2: 9.5
    },
    {
        id: 2,
        nome: "Lupita",
        ra: "2222",
        nota1: 7.5,
        nota2: 7.0
    },
    {
        id: 3,
        nome: "Zoroastro",
        ra: "3333",
        nota1: 3.5,
        nota2: 4.5
    }
];
let proximoIdUsuario = 1;
// Começa depois do maior id já existente (os alunos mockados usam 1, 2 e 3)
let proximoIdAluno = Math.max(0, ...alunos.map((a) => a.id)) + 1;

const calcularMedia = (aluno) => (aluno.nota1 + aluno.nota2) / 2;

const notaValida = (n) =>
  typeof n === "number" && Number.isFinite(n) && n >= 0 && n <= 10;

const textoValido = (s) => typeof s === "string" && s.trim().length > 0;

// Valida os campos de um aluno. Se `parcial` for true, só valida os presentes.
function validarAluno(dados, parcial = false) {
    const erros = [];
    const { nome, ra, nota1, nota2 } = dados || {};

    if (!parcial || nome !== undefined) {
        if (!textoValido(nome)) erros.push("'nome' deve ser uma string não vazia");
    }
    if (!parcial || ra !== undefined) {
        if (!textoValido(ra)) erros.push("'ra' deve ser uma string não vazia");
    }
    if (!parcial || nota1 !== undefined) {
        if (!notaValida(nota1)) erros.push("'nota1' deve ser um número entre 0 e 10");
    }
    if (!parcial || nota2 !== undefined) {
        if (!notaValida(nota2)) erros.push("'nota2' deve ser um número entre 0 e 10");
    }
    return erros;
}

function autenticar(req, res, next) {
    const header = req.headers["authorization"];

    if (!header) {
        return res.status(401).json({ message: "Token não fornecido!" });
    }

    const [tipo, token] = header.split(" ");
    if (tipo !== "Bearer" || !token) {
        return res
        .status(401)
        .json({ message: "Formato do token inválido! Use: Bearer <token>" });
    }

    try {
        req.usuario = jwt.verify(token, JWT_SECRET);
        next();
    } catch (err) {
        const message =
        err.name === "TokenExpiredError" ? "Token expirado!" : "Token inválido!";
        return res.status(401).json({ message });
    }
}

app.post("/register", async (req, res) => {
    const { username, password } = req.body || {};

    if (!textoValido(username) || !textoValido(password)) {
        return res
        .status(400)
        .json({ message: "'username' e 'password' são obrigatórios!" });
    }

    if (usuarios.some((u) => u.username === username)) {
        return res.status(409).json({ message: "Usuário já existe!" });
    }

    const hash = await bcrypt.hash(password, 10);
    const usuario = { id: proximoIdUsuario++, username, password: hash };
    usuarios.push(usuario);

    return res.status(201).json({
        message: "Usuário criado com sucesso!",
        usuario: { id: usuario.id, username: usuario.username },
    });
});

app.post("/login", async (req, res) => {
    const { username, password } = req.body || {};

    if (!textoValido(username) || !textoValido(password)) {
        return res
        .status(400)
        .json({ message: "'username' e 'password' são obrigatórios!" });
    }

    const usuario = usuarios.find((u) => u.username === username);
    const senhaOk = usuario && (await bcrypt.compare(password, usuario.password));

    if (!senhaOk) {
        return res.status(401).json({ message: "Usuário ou senha inválidos!" });
    }

    const token = jwt.sign(
        { id: usuario.id, username: usuario.username },
        JWT_SECRET,
        { expiresIn: JWT_EXPIRES_IN }
    );

    return res.status(200).json({ message: "Login realizado com sucesso!", token });
});

app.use("/alunos", autenticar);

app.get("/alunos", (req, res) => {
    return res.status(200).json(alunos);
});

app.get("/alunos/medias", (req, res) => {
    const resultado = alunos.map((a) => ({ nome: a.nome, media: calcularMedia(a) }));
    return res.status(200).json(resultado);
});

app.get("/alunos/aprovados", (req, res) => {
    const resultado = alunos.map((a) => ({
        nome: a.nome,
        status: calcularMedia(a) >= 6 ? "aprovado" : "reprovado",
    }));
    return res.status(200).json(resultado);
});

app.get("/alunos/:id", (req, res) => {
    const id = Number(req.params.id);
    const aluno = Number.isInteger(id) ? alunos.find((a) => a.id === id) : null;

    if (!aluno) {
        return res.status(404).json({ message: "Aluno não encontrado!" });
    }
    return res.status(200).json(aluno);
});

app.post("/alunos", (req, res) => {
    const erros = validarAluno(req.body);
    if (erros.length > 0) {
        return res.status(400).json({ message: erros.join("; ") });
    }

    const { nome, ra, nota1, nota2 } = req.body;

    if (alunos.some((a) => a.ra === ra.trim())) {
        return res.status(409).json({ message: "Já existe um aluno com este RA!" });
    }

    const aluno = {
        id: proximoIdAluno++,
        nome: nome.trim(),
        ra: ra.trim(),
        nota1,
        nota2,
    };
    alunos.push(aluno);

    return res.status(201).json(aluno);
});

app.put("/alunos/:id", (req, res) => {
    const id = Number(req.params.id);
    const aluno = Number.isInteger(id) ? alunos.find((a) => a.id === id) : null;

    if (!aluno) {
        return res.status(404).json({ message: "Aluno não encontrado!" });
    }

    const erros = validarAluno(req.body, true);
    if (erros.length > 0) {
        return res.status(400).json({ message: erros.join("; ") });
    }

    const { nome, ra, nota1, nota2 } = req.body;

    if (ra !== undefined && alunos.some((a) => a.id !== id && a.ra === ra.trim())) {
        return res.status(409).json({ message: "Já existe um aluno com este RA!" });
    }

    if (nome !== undefined) aluno.nome = nome.trim();
    if (ra !== undefined) aluno.ra = ra.trim();
    if (nota1 !== undefined) aluno.nota1 = nota1;
    if (nota2 !== undefined) aluno.nota2 = nota2;

    return res.status(200).json(aluno);
});

app.delete("/alunos/:id", (req, res) => {
    const id = Number(req.params.id);
    const indice = Number.isInteger(id) ? alunos.findIndex((a) => a.id === id) : -1;

    if (indice === -1) {
        return res.status(404).json({ message: "Aluno não encontrado!" });
    }

    alunos.splice(indice, 1);
    return res.status(200).json({ message: "Aluno removido com sucesso!" });
});

app.use((req, res) => {
    res.status(404).json({ message: "Rota não encontrada!" });
});

// eslint-disable-next-line no-unused-vars
app.use((err, req, res, next) => {
    if (err.type === "entity.parse.failed") {
        return res.status(400).json({ message: "JSON inválido no corpo da requisição!" });
    }
    console.error(err);
    res.status(500).json({ message: "Erro interno do servidor!" });
});

app.listen(PORT, () => {
    console.log(`Servidor rodando em http://localhost:${PORT}`);
});
