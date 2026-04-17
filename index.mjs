//  CREATE TABLE seats (
//      id SERIAL PRIMARY KEY,
//      name VARCHAR(255),
//      isbooked INT DEFAULT 0
//  );
// INSERT INTO seats (isbooked)
// SELECT 0 FROM generate_series(1, 20);

import express from "express";
import pg from "pg";
import { dirname } from "path";
import { fileURLToPath } from "url";
import cors from "cors";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import crypto from "crypto";
import "dotenv/config";

const __dirname = dirname(fileURLToPath(import.meta.url));

const port = process.env.PORT || 8080;

// Equivalent to mongoose connection
// Pool is nothing but group of connections
// If you pick one connection out of the pool and release it
// the pooler will keep that connection open for sometime to other clients to reuse
const pool = new pg.Pool({
    host: "localhost",
    port: 5432,
    user: "postgres",
    password: "postgres",
    database: "book_ticket_db",
    max: 20,
    connectionTimeoutMillis: 0,
    idleTimeoutMillis: 0,
});

const app = new express();
app.use(cors());
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

const generateAccessToken = (payload) => {
    console.log(process.env.JWT_ACCESS_SECRET);

    return jwt.sign(payload, process.env.JWT_ACCESS_SECRET, {
        expiresIn: process.env.JWT_ACCESS_EXPIRES_IN,
    });
};

const generateRefreshToken = (payload) => {
    return jwt.sign(payload, process.env.JWT_REFRESH_SECRET, {
        expiresIn: process.env.JWT_REFRESH_EXPIRES_IN,
    });
};

const hashToken = (token) =>
    crypto.createHash("sha256").update(token).digest("hex");

app.get("/", (req, res) => {
    res.sendFile(__dirname + "/index.html");
});

// register user
app.post("/api/register", async (req, res) => {
    /* 
        - Take data from req
        - Check for exactly 4 fields
        - Check if all the keys are present
        - Put validations on name, email, password
        - Check if user exists
            - If yes, send error in response
            - If no, save the user data in db and send res ok
    */

    const { name, email, password } = req.body;
    if (!name || !email || !password) {
        res.status(400).json({
            message: "One or more fields are missing",
        });
    }

    if (typeof name !== "string") {
        res.status(400).json({
            message: "Name must be a string",
        });
    }

    if (name.length < 2 || name.length > 100) {
        res.status(400).json({
            message: "Name length must be between 2-100",
        });
    }

    if (!/^[A-Za-z ]+$/.test(name)) {
        res.status(400).json({
            message: "Name can only contain letters and spaces",
        });
    }

    if (email.length < 3 || email.length > 254) {
        res.status(400).json({
            message: "Email length should be between 3 and 255",
        });
    }

    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.toLowerCase())) {
        res.status(400).json({
            message: "Email format incorrect",
        });
    }

    const existingUser = await pool.query(
        "SELECT * FROM users where email = $1",
        [email.toLowerCase()],
    );

    if (existingUser.rows.length > 0) {
        res.status(400).json({
            message: "User with this email already exists",
        });
    }

    if (password.length < 8 || password.length > 128) {
        res.status(400).json({
            message: "Password length must be between 8 and 128",
        });
    }

    const encryptedPassword = await bcrypt.hash(password, 12);
    const sql = `
        INSERT INTO users (name, email, password)
        VALUES ($1, $2, $3)
        RETURNING *
    `;

    const result = await pool.query(sql, [name, email, encryptedPassword]);
    const user = result.rows[0];

    delete user.password;
    delete user.refresh_token;

    res.status(200).json(user);
});

app.post("/api/login", async (req, res) => {
    /*
        - Take data from req
        - Check for exactly 2 fields
        - Check if all keys are present
        - Validate email and password
        - Check if user exists
            - If no, send error in response
        - Check password
            - If not matched, send error in res
        - Send access and refresh token
    */
    const { email, password } = req.body;

    if (!email || !password) {
        res.status(400).json({
            message: "One or more fields are missing",
        });
    }

    if (email.length < 3 || email.length > 254) {
        res.status(400).json({
            message: "Email length should be between 3 and 255",
        });
    }

    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.toLowerCase())) {
        res.status(400).json({
            message: "Email format incorrect",
        });
    }

    const existingUser = await pool.query(
        "SELECT * FROM users where email = $1",
        [email.toLowerCase()],
    );

    if (existingUser.rows.length === 0) {
        res.status(400).json({
            message: "User does no exist, please register",
        });
    }

    if (password.length < 8 || password.length > 128) {
        res.status(400).json({
            message: "Password length must be between 8 and 128",
        });
    }

    const encryptedPassword = await pool.query(
        "SELECT password FROM users where email = $1",
        [email.toLowerCase()],
    );

    const isPasswordCorrect = bcrypt.compare(
        password,
        encryptedPassword.rows[0].password,
    );
    if (!isPasswordCorrect) {
        res.status(400).json({
            message: "Password doesn't match",
        });
    }

    const accessToken = generateAccessToken({ id: existingUser.rows[0].id });
    const refreshToken = generateRefreshToken({ id: existingUser.rows[0].id });
    const hashedRefreshToken = hashToken(refreshToken);

    await pool.query(
        `
            UPDATE users 
            SET refresh_token = $1
            WHERE email = $2
        `,
        [hashedRefreshToken, email.toLowerCase()],
    );

    const user = existingUser.rows[0];

    delete user.password;
    delete user.refresh_token;

    res.status(200)
        .cookie("refreshToken", refreshToken, {
            httpOnly: true,
            secure: true,
            sameSite: "strict",
            maxAge: 7 * 24 * 60 * 60 * 1000,
        })
        .json({ user, accessToken });
});

//get all seats
app.get("/seats", async (req, res) => {
    const result = await pool.query("select * from seats"); // equivalent to Seats.find() in mongoose
    res.send(result.rows);
});

//book a seat give the seatId and your name

app.put("/:id/:name", async (req, res) => {
    try {
        const id = req.params.id;
        const name = req.params.name;
        // payment integration should be here
        // verify payment
        const conn = await pool.connect(); // pick a connection from the pool
        //begin transaction
        // KEEP THE TRANSACTION AS SMALL AS POSSIBLE
        await conn.query("BEGIN");
        //getting the row to make sure it is not booked
        /// $1 is a variable which we are passing in the array as the second parameter of query function,
        // Why do we use $1? -> this is to avoid SQL INJECTION
        // (If you do ${id} directly in the query string,
        // then it can be manipulated by the user to execute malicious SQL code)
        const sql =
            "SELECT * FROM seats where id = $1 and isbooked = 0 FOR UPDATE";
        const result = await conn.query(sql, [id]);

        //if no rows found then the operation should fail can't book
        // This shows we Do not have the current seat available for booking
        if (result.rowCount === 0) {
            res.send({ error: "Seat already booked" });
            return;
        }
        //if we get the row, we are safe to update
        const sqlU = "update seats set isbooked = 1, name = $2 where id = $1";
        const updateResult = await conn.query(sqlU, [id, name]); // Again to avoid SQL INJECTION we are using $1 and $2 as placeholders

        //end transaction by committing
        await conn.query("COMMIT");
        conn.release(); // release the connection back to the pool (so we do not keep the connection open unnecessarily)
        res.send(updateResult);
    } catch (ex) {
        console.log(ex);
        res.send(500);
    }
});

app.listen(port, () => console.log("Server starting on port: " + port));
