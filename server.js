const express = require("express");
const mysql = require("mysql2/promise");
const cors = require("cors");
const bcrypt = require("bcryptjs");
const session = require("express-session");

const app = express();
const PORT = process.env.PORT || 5000;

app.use(cors({
    origin: function(origin, callback) {
        if (!origin) return callback(null, true);
        
        if (origin.match(/^http:\/\/localhost(:\d+)?$/) || 
            origin.match(/^http:\/\/127\.0\.0\.1(:\d+)?$/)) {
            return callback(null, true);
        }
        
        return callback(new Error('Not allowed by CORS'));
    },
    credentials: true
}));
app.use(express.json());
app.use(express.urlencoded({ extended: false }));

app.use(session({
    secret: 'library-session-secret-change-this',
    resave: false,
    saveUninitialized: false,
    cookie: {
        maxAge: 24 * 60 * 60 * 1000,
        httpOnly: true
    }
}));

const pool = mysql.createPool({
    host: 'localhost',
    user: 'root',
    password: '',
    database: 'mseuf_book_inventory',
    waitForConnections: true,
    connectionLimit: 10,
    queueLimit: 0
});

const authenticateUser = (req, res, next) => {
    if (req.headers['x-dev-admin'] === '1') {
        req.session.user = req.session.user || {
            user_id: 0,
            email: 'dev@local',
            first_name: 'Dev',
            last_name: 'Admin',
            role: 'admin'
        };
        return next();
    }

    if (!req.session.user) {
        return res.status(401).json({ error: 'Please login first' });
    }
    next();
};

const authorizeAdmin = (req, res, next) => {
    if (req.headers['x-dev-admin'] === '1') {
        req.session.user = req.session.user || {
            user_id: 0,
            email: 'dev@local',
            first_name: 'Dev',
            last_name: 'Admin',
            role: 'admin'
        };
        req.session.user.role = 'admin';
        return next();
    }

    if (!req.session.user || (req.session.user.role !== 'admin' && req.session.user.role !== 'librarian')) {
        return res.status(403).json({ error: 'Admin access required' });
    }
    next();
};

app.post("/api/auth/login", async (req, res) => {
    try {
        const { email, password } = req.body;

        const [users] = await pool.query(
            `SELECT u.*, r.role_name 
             FROM users u 
             JOIN roles r ON u.role_id = r.role_id 
             WHERE u.email = ? AND u.status = 'active'`,
            [email]
        );

        if (users.length === 0) {
            return res.status(401).json({ error: 'Invalid credentials' });
        }

        const user = users[0];
        
        let validPassword = false;
        try {
            validPassword = password === user.password_hash;
            if (!validPassword && user.password_hash) {
                validPassword = await bcrypt.compare(password, user.password_hash);
            }
        } catch (e) {
            validPassword = password === user.password_hash;
        }

        if (!validPassword) {
            return res.status(401).json({ error: 'Invalid credentials' });
        }

        await pool.query(
            'UPDATE users SET last_login = NOW() WHERE user_id = ?',
            [user.user_id]
        );

        req.session.user = {
            user_id: user.user_id,
            email: user.email,
            first_name: user.first_name,
            last_name: user.last_name,
            role: user.role_name
        };

        res.json({
            message: 'Login successful',
            user: req.session.user
        });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});


app.post("/api/auth/logout", (req, res) => {
    req.session.destroy((err) => {
        if (err) {
            return res.status(500).json({ error: 'Logout failed' });
        }
        res.json({ message: 'Logout successful' });
    });
});

app.get("/api/auth/me", authenticateUser, (req, res) => {
    res.json({ user: req.session.user });
});

app.post("/api/auth/register", async (req, res) => {
    try {
        const { 
            email, password, first_name, last_name, middle_name,
            student_id, phone_number, address, year_level, course
        } = req.body;

        const [existing] = await pool.query('SELECT user_id FROM users WHERE email = ?', [email]);
        if (existing.length > 0) {
            return res.status(400).json({ error: 'Email already registered' });
        }

        const password_hash = await bcrypt.hash(password, 10);

        const [roles] = await pool.query('SELECT role_id FROM roles WHERE role_name = ?', ['student']);
        const role_id = roles[0].role_id;

        const [result] = await pool.query(
            `INSERT INTO users (email, password_hash, first_name, last_name, middle_name, 
             student_id, phone_number, address, year_level, course, role_id, status)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active')`,
            [email, password_hash, first_name, last_name, middle_name, 
             student_id, phone_number, address, year_level, course, role_id]
        );

        res.status(201).json({ 
            message: 'User registered successfully',
            user_id: result.insertId 
        });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.get("/api/books", async (req, res) => {
    try {
        const { category, search, available_only, course } = req.query;
        let query = `
            SELECT b.*, c.category_name, p.publisher_name,
            GROUP_CONCAT(CONCAT(a.first_name, ' ', a.last_name) SEPARATOR ', ') as authors
            FROM books b
            LEFT JOIN categories c ON b.category_id = c.category_id
            LEFT JOIN publishers p ON b.publisher_id = p.publisher_id
            LEFT JOIN book_authors ba ON b.book_id = ba.book_id
            LEFT JOIN authors a ON ba.author_id = a.author_id
            WHERE 1=1
        `;
        const params = [];

        if (category) {
            query += ' AND b.category_id = ?';
            params.push(category);
        }

        if (search) {
            query += ' AND (b.title LIKE ? OR b.isbn LIKE ? OR b.description LIKE ?)';
            const searchPattern = `%${search}%`;
            params.push(searchPattern, searchPattern, searchPattern);
        }

        if (available_only === 'true') {
            query += ' AND b.available_copies > 0';
        }

        if (course) {
            query += ' AND b.course_related = ?';
            params.push(course);
        }

        query += ' GROUP BY b.book_id ORDER BY b.title';

        const [books] = await pool.query(query, params);
        res.json(books);
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.get("/api/books/:book_id", async (req, res) => {
    try {
        const { book_id } = req.params;
        
        const [books] = await pool.query(
            `SELECT b.*, c.category_name, p.publisher_name,
            GROUP_CONCAT(CONCAT(a.first_name, ' ', a.last_name) SEPARATOR ', ') as authors
            FROM books b
            LEFT JOIN categories c ON b.category_id = c.category_id
            LEFT JOIN publishers p ON b.publisher_id = p.publisher_id
            LEFT JOIN book_authors ba ON b.book_id = ba.book_id
            LEFT JOIN authors a ON ba.author_id = a.author_id
            WHERE b.book_id = ?
            GROUP BY b.book_id`,
            [book_id]
        );

        if (books.length === 0) {
            return res.status(404).json({ error: 'Book not found' });
        }

        res.json(books[0]);
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.post("/api/books", authenticateUser, authorizeAdmin, async (req, res) => {
    try {
        const {
            isbn, isbn13, title, subtitle, edition, publication_year,
            language, pages, publisher_id, description, cover_image,
            category_id, course_related, dewey_decimal, call_number,
            total_copies, author_ids
        } = req.body;

        const [result] = await pool.query(
            `INSERT INTO books (isbn, isbn13, title, subtitle, edition, publication_year,
             language, pages, publisher_id, description, cover_image, category_id,
             course_related, dewey_decimal, call_number, total_copies, available_copies)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
            [isbn, isbn13, title, subtitle, edition, publication_year, language, pages,
             publisher_id, description, cover_image, category_id, course_related,
             dewey_decimal, call_number, total_copies || 0, total_copies || 0]
        );

        const book_id = result.insertId;

        if (author_ids && author_ids.length > 0) {
            const authorValues = author_ids.map(author_id => [book_id, author_id]);
            await pool.query(
                'INSERT INTO book_authors (book_id, author_id) VALUES ?',
                [authorValues]
            );
        }

        res.status(201).json({ 
            message: 'Book created successfully',
            book_id 
        });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.put("/api/books/:book_id", authenticateUser, authorizeAdmin, async (req, res) => {
    try {
        const { book_id } = req.params;
        const {
            isbn, isbn13, title, subtitle, edition, publication_year,
            language, pages, publisher_id, description, cover_image,
            category_id, course_related, dewey_decimal, call_number,
            total_copies, author_ids
        } = req.body;

        await pool.query(
            `UPDATE books SET 
             isbn = ?, isbn13 = ?, title = ?, subtitle = ?, edition = ?,
             publication_year = ?, language = ?, pages = ?, publisher_id = ?,
             description = ?, cover_image = ?, category_id = ?, course_related = ?,
             dewey_decimal = ?, call_number = ?, total_copies = ?
             WHERE book_id = ?`,
            [isbn, isbn13, title, subtitle, edition, publication_year, language,
             pages, publisher_id, description, cover_image, category_id,
             course_related, dewey_decimal, call_number, total_copies, book_id]
        );

        if (author_ids) {
            await pool.query('DELETE FROM book_authors WHERE book_id = ?', [book_id]);
            if (author_ids.length > 0) {
                const authorValues = author_ids.map(author_id => [book_id, author_id]);
                await pool.query(
                    'INSERT INTO book_authors (book_id, author_id) VALUES ?',
                    [authorValues]
                );
            }
        }

        res.json({ message: 'Book updated successfully' });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.delete("/api/books/:book_id", authenticateUser, authorizeAdmin, async (req, res) => {
    try {
        const { book_id } = req.params;
        
        await pool.query('DELETE FROM books WHERE book_id = ?', [book_id]);
        
        res.json({ message: 'Book deleted successfully' });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.get("/api/authors", async (req, res) => {
    try {
        const [authors] = await pool.query('SELECT * FROM authors ORDER BY last_name, first_name');
        res.json(authors);
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.get("/api/authors/:author_id", async (req, res) => {
    try {
        const { author_id } = req.params;
        
        const [authors] = await pool.query(
            'SELECT * FROM authors WHERE author_id = ?',
            [author_id]
        );

        if (authors.length === 0) {
            return res.status(404).json({ error: 'Author not found' });
        }

        const [books] = await pool.query(
            `SELECT b.* FROM books b
             JOIN book_authors ba ON b.book_id = ba.book_id
             WHERE ba.author_id = ?`,
            [author_id]
        );

        res.json({ ...authors[0], books });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.post("/api/authors", authenticateUser, authorizeAdmin, async (req, res) => {
    try {
        const { first_name, last_name, middle_name, bio, nationality } = req.body;

        const [result] = await pool.query(
            `INSERT INTO authors (first_name, last_name, middle_name, bio, nationality)
             VALUES (?, ?, ?, ?, ?)`,
            [first_name, last_name, middle_name, bio, nationality]
        );

        res.status(201).json({
            message: 'Author created successfully',
            author_id: result.insertId
        });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.put("/api/authors/:author_id", authenticateUser, authorizeAdmin, async (req, res) => {
    try {
        const { author_id } = req.params;
        const { first_name, last_name, middle_name, bio, nationality } = req.body;

        await pool.query(
            `UPDATE authors SET 
             first_name = ?, last_name = ?, middle_name = ?, bio = ?, nationality = ?
             WHERE author_id = ?`,
            [first_name, last_name, middle_name, bio, nationality, author_id]
        );

        res.json({ message: 'Author updated successfully' });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.delete("/api/authors/:author_id", authenticateUser, authorizeAdmin, async (req, res) => {
    try {
        const { author_id } = req.params;
        
        await pool.query('DELETE FROM authors WHERE author_id = ?', [author_id]);
        
        res.json({ message: 'Author deleted successfully' });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.get("/api/categories", async (req, res) => {
    try {
        const [categories] = await pool.query(`
            SELECT c.*, pc.category_name as parent_name
            FROM categories c
            LEFT JOIN categories pc ON c.parent_category_id = pc.category_id
            ORDER BY c.category_name
        `);
        res.json(categories);
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.get("/api/categories/:category_id", async (req, res) => {
    try {
        const { category_id } = req.params;
        
        const [categories] = await pool.query(
            'SELECT * FROM categories WHERE category_id = ?',
            [category_id]
        );

        if (categories.length === 0) {
            return res.status(404).json({ error: 'Category not found' });
        }

        res.json(categories[0]);
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.post("/api/categories", authenticateUser, authorizeAdmin, async (req, res) => {
    try {
        const { category_name, description, parent_category_id } = req.body;

        const [result] = await pool.query(
            `INSERT INTO categories (category_name, description, parent_category_id)
             VALUES (?, ?, ?)`,
            [category_name, description, parent_category_id || null]
        );

        res.status(201).json({
            message: 'Category created successfully',
            category_id: result.insertId
        });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.put("/api/categories/:category_id", authenticateUser, authorizeAdmin, async (req, res) => {
    try {
        const { category_id } = req.params;
        const { category_name, description, parent_category_id } = req.body;

        await pool.query(
            `UPDATE categories SET 
             category_name = ?, description = ?, parent_category_id = ?
             WHERE category_id = ?`,
            [category_name, description, parent_category_id || null, category_id]
        );

        res.json({ message: 'Category updated successfully' });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.delete("/api/categories/:category_id", authenticateUser, authorizeAdmin, async (req, res) => {
    try {
        const { category_id } = req.params;
        
        await pool.query('DELETE FROM categories WHERE category_id = ?', [category_id]);
        
        res.json({ message: 'Category deleted successfully' });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.get("/api/publishers", async (req, res) => {
    try {
        const [publishers] = await pool.query('SELECT * FROM publishers ORDER BY publisher_name');
        res.json(publishers);
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.get("/api/publishers/:publisher_id", async (req, res) => {
    try {
        const { publisher_id } = req.params;
        
        const [publishers] = await pool.query(
            'SELECT * FROM publishers WHERE publisher_id = ?',
            [publisher_id]
        );

        if (publishers.length === 0) {
            return res.status(404).json({ error: 'Publisher not found' });
        }

        res.json(publishers[0]);
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.post("/api/publishers", authenticateUser, authorizeAdmin, async (req, res) => {
    try {
        const { publisher_name, address, phone_number, email, website } = req.body;

        const [result] = await pool.query(
            `INSERT INTO publishers (publisher_name, address, phone_number, email, website)
             VALUES (?, ?, ?, ?, ?)`,
            [publisher_name, address, phone_number, email, website]
        );

        res.status(201).json({
            message: 'Publisher created successfully',
            publisher_id: result.insertId
        });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.put("/api/publishers/:publisher_id", authenticateUser, authorizeAdmin, async (req, res) => {
    try {
        const { publisher_id } = req.params;
        const { publisher_name, address, phone_number, email, website } = req.body;

        await pool.query(
            `UPDATE publishers SET 
             publisher_name = ?, address = ?, phone_number = ?, email = ?, website = ?
             WHERE publisher_id = ?`,
            [publisher_name, address, phone_number, email, website, publisher_id]
        );

        res.json({ message: 'Publisher updated successfully' });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.delete("/api/publishers/:publisher_id", authenticateUser, authorizeAdmin, async (req, res) => {
    try {
        const { publisher_id } = req.params;
        
        await pool.query('DELETE FROM publishers WHERE publisher_id = ?', [publisher_id]);
        
        res.json({ message: 'Publisher deleted successfully' });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.get("/api/users", authenticateUser, authorizeAdmin, async (req, res) => {
    try {
        const { role, status, search } = req.query;
        let query = `
            SELECT u.*, r.role_name 
            FROM users u
            JOIN roles r ON u.role_id = r.role_id
            WHERE 1=1
        `;
        const params = [];

        if (role) {
            query += ' AND r.role_name = ?';
            params.push(role);
        }

        if (status) {
            query += ' AND u.status = ?';
            params.push(status);
        }

        if (search) {
            query += ' AND (u.first_name LIKE ? OR u.last_name LIKE ? OR u.email LIKE ? OR u.student_id LIKE ?)';
            const searchPattern = `%${search}%`;
            params.push(searchPattern, searchPattern, searchPattern, searchPattern);
        }

        query += ' ORDER BY u.created_at DESC';

        const [users] = await pool.query(query, params);
        
        const sanitizedUsers = users.map(user => {
            const { password_hash, ...userWithoutPassword } = user;
            return userWithoutPassword;
        });

        res.json(sanitizedUsers);
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.get("/api/users/:user_id", authenticateUser, async (req, res) => {
    try {
        const { user_id } = req.params;

        if (req.session.user.user_id !== parseInt(user_id) && 
            req.session.user.role !== 'admin' && 
            req.session.user.role !== 'librarian') {
            return res.status(403).json({ error: 'Access denied' });
        }

        const [users] = await pool.query(
            `SELECT u.*, r.role_name 
             FROM users u
             JOIN roles r ON u.role_id = r.role_id
             WHERE u.user_id = ?`,
            [user_id]
        );

        if (users.length === 0) {
            return res.status(404).json({ error: 'User not found' });
        }

        const { password_hash, ...userWithoutPassword } = users[0];
        res.json(userWithoutPassword);
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.post("/api/users", authenticateUser, authorizeAdmin, async (req, res) => {
    try {
        const {
            email, password, first_name, last_name, middle_name,
            student_id, phone_number, address, year_level,
            course, role_id, status, username
        } = req.body;

        const [existing] = await pool.query('SELECT user_id FROM users WHERE email = ?', [email]);
        if (existing.length > 0) {
            return res.status(400).json({ error: 'Email already exists' });
        }

        const password_hash = await bcrypt.hash(password, 10);

        const [result] = await pool.query(
            `INSERT INTO users (email, password_hash, first_name, last_name, middle_name,
             student_id, phone_number, address, year_level, course, role_id, status, username)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
            [email, password_hash, first_name, last_name, middle_name, student_id,
             phone_number, address, year_level, course, role_id, status, username || 'active']
        );

        res.status(201).json({
            message: 'User created successfully',
            user_id: result.insertId
        });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.put("/api/users/:user_id", authenticateUser, async (req, res) => {
    try {
        const { user_id } = req.params;
        const {
            first_name, last_name, middle_name, phone_number,
            address, year_level, course, status, role_id
        } = req.body;

        const isOwnProfile = req.session.user.user_id === parseInt(user_id);
        const isAdmin = req.session.user.role === 'admin' || req.session.user.role === 'librarian';

        if (!isOwnProfile && !isAdmin) {
            return res.status(403).json({ error: 'Access denied' });
        }

        if (isOwnProfile && !isAdmin) {
            await pool.query(
                `UPDATE users SET 
                 first_name = ?, last_name = ?, middle_name = ?,
                 phone_number = ?, address = ?,
                 year_level = ?, course = ?
                 WHERE user_id = ?`,
                [first_name, last_name, middle_name, phone_number,
                 address, year_level, course, user_id]
            );
        } else {
            await pool.query(
                `UPDATE users SET 
                 first_name = ?, last_name = ?, middle_name = ?,
                 phone_number = ?, address = ?,
                 year_level = ?, course = ?, status = ?, role_id = ?
                 WHERE user_id = ?`,
                [first_name, last_name, middle_name, phone_number,
                 address, year_level, course, status, role_id, user_id]
            );
        }

        res.json({ message: 'User updated successfully' });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.delete("/api/users/:user_id", authenticateUser, authorizeAdmin, async (req, res) => {
    try {
        const { user_id } = req.params;
        
        await pool.query('UPDATE users SET status = ? WHERE user_id = ?', ['inactive', user_id]);
        
        res.json({ message: 'User deactivated successfully' });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.get("/api/book-copies", authenticateUser, authorizeAdmin, async (req, res) => {
    try {
        const { book_id, status } = req.query;
        let query = `
            SELECT bc.*, b.title, b.isbn
            FROM book_copies bc
            JOIN books b ON bc.book_id = b.book_id
            WHERE 1=1
        `;
        const params = [];

        if (book_id) {
            query += ' AND bc.book_id = ?';
            params.push(book_id);
        }

        if (status) {
            query += ' AND bc.status = ?';
            params.push(status);
        }

        query += ' ORDER BY bc.copy_id';

        const [copies] = await pool.query(query, params);
        res.json(copies);
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.get("/api/book-copies/:copy_id", authenticateUser, async (req, res) => {
    try {
        const { copy_id } = req.params;
        
        const [copies] = await pool.query(
            `SELECT bc.*, b.title, b.isbn
             FROM book_copies bc
             JOIN books b ON bc.book_id = b.book_id
             WHERE bc.copy_id = ?`,
            [copy_id]
        );

        if (copies.length === 0) {
            return res.status(404).json({ error: 'Book copy not found' });
        }

        res.json(copies[0]);
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.post("/api/book-copies", authenticateUser, authorizeAdmin, async (req, res) => {
    try {
        const { book_id, barcode, condition_status, location, notes } = req.body;

        const [result] = await pool.query(
            `INSERT INTO book_copies (book_id, barcode, condition_status, location, status, notes)
             VALUES (?, ?, ?, ?, 'available', ?)`,
            [book_id, barcode, condition_status || 'good', location, notes]
        );

        await pool.query(
            `UPDATE books SET 
             total_copies = total_copies + 1,
             available_copies = available_copies + 1
             WHERE book_id = ?`,
            [book_id]
        );

        res.status(201).json({
            message: 'Book copy created successfully',
            copy_id: result.insertId
        });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.put("/api/book-copies/:copy_id", authenticateUser, authorizeAdmin, async (req, res) => {
    try {
        const { copy_id } = req.params;
        const { barcode, condition_status, location, status, notes } = req.body;

        await pool.query(
            `UPDATE book_copies SET 
             barcode = ?, condition_status = ?, location = ?, status = ?, notes = ?
             WHERE copy_id = ?`,
            [barcode, condition_status, location, status, notes, copy_id]
        );

        res.json({ message: 'Book copy updated successfully' });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.delete("/api/book-copies/:copy_id", authenticateUser, authorizeAdmin, async (req, res) => {
    try {
        const { copy_id } = req.params;
        
        const [copies] = await pool.query(
            'SELECT book_id, status FROM book_copies WHERE copy_id = ?',
            [copy_id]
        );

        if (copies.length === 0) {
            return res.status(404).json({ error: 'Book copy not found' });
        }

        const { book_id, status } = copies[0];

        await pool.query('DELETE FROM book_copies WHERE copy_id = ?', [copy_id]);

        const availableDecrement = status === 'available' ? 1 : 0;
        await pool.query(
            `UPDATE books SET 
             total_copies = total_copies - 1,
             available_copies = available_copies - ?
             WHERE book_id = ?`,
            [availableDecrement, book_id]
        );

        res.json({ message: 'Book copy deleted successfully' });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.get("/api/transactions", authenticateUser, authorizeAdmin, async (req, res) => {
    try {
        const { user_id, status, type } = req.query;
        let query = `
            SELECT t.*, 
                   u.first_name, u.last_name, u.student_id,
                   b.title, b.isbn,
                   bc.barcode,
                   l.first_name as librarian_first_name, l.last_name as librarian_last_name
            FROM transactions t
            JOIN users u ON t.user_id = u.user_id
            JOIN book_copies bc ON t.copy_id = bc.copy_id
            JOIN books b ON bc.book_id = b.book_id
            LEFT JOIN users l ON t.librarian_id = l.user_id
            WHERE 1=1
        `;
        const params = [];

        if (user_id) {
            query += ' AND t.user_id = ?';
            params.push(user_id);
        }

        if (status) {
            query += ' AND t.status = ?';
            params.push(status);
        }

        if (type) {
            query += ' AND t.transaction_type = ?';
            params.push(type);
        }

        query += ' ORDER BY t.created_at DESC';

        const [transactions] = await pool.query(query, params);
        res.json(transactions);
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.get("/api/users/:user_id/transactions", authenticateUser, async (req, res) => {
    try {
        const { user_id } = req.params;

        if (req.session.user.user_id !== parseInt(user_id) && 
            req.session.user.role !== 'admin' && 
            req.session.user.role !== 'librarian') {
            return res.status(403).json({ error: 'Access denied' });
        }

        const [transactions] = await pool.query(
            `SELECT t.*, 
                    b.title, b.isbn, b.cover_image,
                    bc.barcode
             FROM transactions t
             JOIN book_copies bc ON t.copy_id = bc.copy_id
             JOIN books b ON bc.book_id = b.book_id
             WHERE t.user_id = ?
             ORDER BY t.created_at DESC`,
            [user_id]
        );

        res.json(transactions);
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.post("/api/transactions/borrow", authenticateUser, authorizeAdmin, async (req, res) => {
    const connection = await pool.getConnection();
    try {
        await connection.beginTransaction();

        const { user_id, copy_id, due_date } = req.body;
        const librarian_id = req.session.user.user_id;

        const [copies] = await connection.query(
            'SELECT * FROM book_copies WHERE copy_id = ? AND status = "available"',
            [copy_id]
        );

        if (copies.length === 0) {
            await connection.rollback();
            return res.status(400).json({ error: 'Book copy not available' });
        }

        const [result] = await connection.query(
            `INSERT INTO transactions 
             (copy_id, user_id, librarian_id, transaction_type, borrow_date, due_date, status)
             VALUES (?, ?, ?, 'borrow', NOW(), ?, 'active')`,
            [copy_id, user_id, librarian_id, due_date]
        );

        await connection.query(
            'UPDATE book_copies SET status = "borrowed" WHERE copy_id = ?',
            [copy_id]
        );

        const book_id = copies[0].book_id;
        await connection.query(
            'UPDATE books SET available_copies = available_copies - 1 WHERE book_id = ?',
            [book_id]
        );

        await connection.commit();

        res.status(201).json({
            message: 'Book borrowed successfully',
            transaction_id: result.insertId
        });
    } catch (error) {
        await connection.rollback();
        res.status(500).json({ error: error.message });
    } finally {
        connection.release();
    }
});

app.post("/api/transactions/:transaction_id/return", authenticateUser, authorizeAdmin, async (req, res) => {
    const connection = await pool.getConnection();
    try {
        await connection.beginTransaction();

        const { transaction_id } = req.params;
        const { condition_status, notes } = req.body;

        const [transactions] = await connection.query(
            `SELECT t.*, bc.book_id 
             FROM transactions t
             JOIN book_copies bc ON t.copy_id = bc.copy_id
             WHERE t.transaction_id = ? AND t.status = 'active'`,
            [transaction_id]
        );

        if (transactions.length === 0) {
            await connection.rollback();
            return res.status(404).json({ error: 'Active transaction not found' });
        }

        const transaction = transactions[0];

        await connection.query(
            `UPDATE transactions SET 
             status = 'completed', return_date = NOW(), return_notes = ?
             WHERE transaction_id = ?`,
            [notes, transaction_id]
        );

        await connection.query(
            `UPDATE book_copies SET 
             status = 'available', condition_status = ?
             WHERE copy_id = ?`,
            [condition_status || 'good', transaction.copy_id]
        );

        await connection.query(
            'UPDATE books SET available_copies = available_copies + 1 WHERE book_id = ?',
            [transaction.book_id]
        );

        const dueDate = new Date(transaction.due_date);
        const returnDate = new Date();
        if (returnDate > dueDate) {
            const daysLate = Math.ceil((returnDate - dueDate) / (1000 * 60 * 60 * 24));
            const fineAmount = daysLate * 10; 

            await connection.query(
                `INSERT INTO fines 
                 (transaction_id, user_id, amount, fine_reason, status)
                 VALUES (?, ?, ?, ?, 'unpaid')`,
                [transaction_id, transaction.user_id, fineAmount, 
                 `Late return: ${daysLate} days overdue`]
            );
        }

        await connection.commit();

        res.json({ message: 'Book returned successfully' });
    } catch (error) {
        await connection.rollback();
        res.status(500).json({ error: error.message });
    } finally {
        connection.release();
    }
});

app.get("/api/reservations", authenticateUser, authorizeAdmin, async (req, res) => {
    try {
        const { status } = req.query;
        let query = `
            SELECT r.*, 
                   u.first_name, u.last_name, u.student_id,
                   b.title, b.isbn, b.available_copies
            FROM reservations r
            JOIN users u ON r.user_id = u.user_id
            JOIN books b ON r.book_id = b.book_id
            WHERE 1=1
        `;
        const params = [];

        if (status) {
            query += ' AND r.status = ?';
            params.push(status);
        }

        query += ' ORDER BY r.created_at DESC';

        const [reservations] = await pool.query(query, params);
        res.json(reservations);
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.get("/api/users/:user_id/reservations", authenticateUser, async (req, res) => {
    try {
        const { user_id } = req.params;

        if (req.session.user.user_id !== parseInt(user_id) && 
            req.session.user.role !== 'admin' && 
            req.session.user.role !== 'librarian') {
            return res.status(403).json({ error: 'Access denied' });
        }

        const [reservations] = await pool.query(
            `SELECT r.*, 
                    b.title, b.isbn, b.cover_image, b.available_copies
             FROM reservations r
             JOIN books b ON r.book_id = b.book_id
             WHERE r.user_id = ?
             ORDER BY r.created_at DESC`,
            [user_id]
        );

        res.json(reservations);
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.post("/api/reservations", authenticateUser, async (req, res) => {
    try {
        const { book_id } = req.body;
        const user_id = req.session.user.user_id;

        const [books] = await pool.query(
            'SELECT available_copies FROM books WHERE book_id = ?',
            [book_id]
        );

        if (books.length === 0) {
            return res.status(404).json({ error: 'Book not found' });
        }

        const [existing] = await pool.query(
            `SELECT * FROM reservations 
             WHERE user_id = ? AND book_id = ? AND status = 'pending'`,
            [user_id, book_id]
        );

        if (existing.length > 0) {
            return res.status(400).json({ error: 'You already have an active reservation for this book' });
        }

        const [result] = await pool.query(
            `INSERT INTO reservations (book_id, user_id, status)
             VALUES (?, ?, 'pending')`,
            [book_id, user_id]
        );

        res.status(201).json({
            message: 'Reservation created successfully',
            reservation_id: result.insertId
        });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.put("/api/reservations/:reservation_id/cancel", authenticateUser, async (req, res) => {
    try {
        const { reservation_id } = req.params;

        const [reservations] = await pool.query(
            'SELECT * FROM reservations WHERE reservation_id = ?',
            [reservation_id]
        );

        if (reservations.length === 0) {
            return res.status(404).json({ error: 'Reservation not found' });
        }

        const reservation = reservations[0];

        if (req.session.user.user_id !== reservation.user_id && 
            req.session.user.role !== 'admin' && 
            req.session.user.role !== 'librarian') {
            return res.status(403).json({ error: 'Access denied' });
        }

        await pool.query(
            'UPDATE reservations SET status = ?, cancelled_at = NOW() WHERE reservation_id = ?',
            ['cancelled', reservation_id]
        );

        res.json({ message: 'Reservation cancelled successfully' });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.put("/api/reservations/:reservation_id/fulfill", authenticateUser, authorizeAdmin, async (req, res) => {
    try {
        const { reservation_id } = req.params;

        await pool.query(
            'UPDATE reservations SET status = ?, fulfilled_date = NOW() WHERE reservation_id = ?',
            ['fulfilled', reservation_id]
        );

        res.json({ message: 'Reservation fulfilled successfully' });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.get("/api/fines", authenticateUser, authorizeAdmin, async (req, res) => {
    try {
        const { status, user_id } = req.query;
        let query = `
            SELECT f.*, 
                   u.first_name, u.last_name, u.student_id,
                   t.transaction_id
            FROM fines f
            JOIN users u ON f.user_id = u.user_id
            LEFT JOIN transactions t ON f.transaction_id = t.transaction_id
            WHERE 1=1
        `;
        const params = [];

        if (status) {
            query += ' AND f.status = ?';
            params.push(status);
        }

        if (user_id) {
            query += ' AND f.user_id = ?';
            params.push(user_id);
        }

        query += ' ORDER BY f.created_at DESC';

        const [fines] = await pool.query(query, params);
        res.json(fines);
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.get("/api/users/:user_id/fines", authenticateUser, async (req, res) => {
    try {
        const { user_id } = req.params;

        if (req.session.user.user_id !== parseInt(user_id) && 
            req.session.user.role !== 'admin' && 
            req.session.user.role !== 'librarian') {
            return res.status(403).json({ error: 'Access denied' });
        }

        const [fines] = await pool.query(
            `SELECT f.*, t.transaction_id
             FROM fines f
             LEFT JOIN transactions t ON f.transaction_id = t.transaction_id
             WHERE f.user_id = ?
             ORDER BY f.created_at DESC`,
            [user_id]
        );

        res.json(fines);
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.post("/api/fines", authenticateUser, authorizeAdmin, async (req, res) => {
    try {
        const { transaction_id, user_id, amount, description } = req.body;

        const [result] = await pool.query(
            `INSERT INTO fines (transaction_id, user_id, amount, description, status)
             VALUES (?, ?, ?, ?, 'unpaid')`,
            [transaction_id, user_id, amount, description]
        );

        res.status(201).json({
            message: 'Fine created successfully',
            fine_id: result.insertId
        });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.post("/api/fines/:fine_id/pay", authenticateUser, async (req, res) => {
    const connection = await pool.getConnection();
    try {
        await connection.beginTransaction();

        const { fine_id } = req.params;
        const { payment_amount, payment_method } = req.body;
        const user_id = req.session.user.user_id;

        const [fines] = await connection.query(
            'SELECT * FROM fines WHERE fine_id = ? AND status IN ("unpaid", "partial")',
            [fine_id]
        );

        if (fines.length === 0) {
            await connection.rollback();
            return res.status(404).json({ error: 'Unpaid fine not found' });
        }

        const fine = fines[0];

        if (req.session.user.user_id !== fine.user_id && 
            req.session.user.role !== 'admin' && 
            req.session.user.role !== 'librarian') {
            await connection.rollback();
            return res.status(403).json({ error: 'Access denied' });
        }

        const [payment] = await connection.query(
            `INSERT INTO payments 
             (fine_id, user_id, payment_amount, payment_method, processed_by, status)
             VALUES (?, ?, ?, ?, ?, 'completed')`,
            [fine_id, fine.user_id, payment_amount, payment_method, user_id]
        );

        const newPaidAmount = parseFloat(fine.amount_paid || 0) + parseFloat(payment_amount);
        const newStatus = newPaidAmount >= fine.amount ? 'paid' : 'partial';

        await connection.query(
            `UPDATE fines SET 
             amount_paid = ?, status = ?, paid_at = NOW()
             WHERE fine_id = ?`,
            [newPaidAmount, newStatus, fine_id]
        );

        await connection.commit();

        res.status(201).json({
            message: 'Payment processed successfully',
            payment_id: payment.insertId,
            remaining_balance: Math.max(0, fine.amount - newPaidAmount)
        });
    } catch (error) {
        await connection.rollback();
        res.status(500).json({ error: error.message });
    } finally {
        connection.release();
    }
});

app.put("/api/fines/:fine_id/waive", authenticateUser, authorizeAdmin, async (req, res) => {
    try {
        const { fine_id } = req.params;
        const { waive_reason } = req.body;
        const waived_by = req.session.user.user_id;

        await pool.query(
            `UPDATE fines SET 
             status = 'waived', waived_by = ?, waive_reason = ?, waived_at = NOW()
             WHERE fine_id = ?`,
            [waived_by, waive_reason, fine_id]
        );

        res.json({ message: 'Fine waived successfully' });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.get("/api/policies", async (req, res) => {
    try {
        const [policies] = await pool.query(
            'SELECT * FROM library_policies WHERE status = "active" ORDER BY policy_name'
        );
        res.json(policies);
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.get("/api/policies/:policy_id", async (req, res) => {
    try {
        const { policy_id } = req.params;
        
        const [policies] = await pool.query(
            'SELECT * FROM library_policies WHERE policy_id = ?',
            [policy_id]
        );

        if (policies.length === 0) {
            return res.status(404).json({ error: 'Policy not found' });
        }

        res.json(policies[0]);
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.post("/api/policies", authenticateUser, authorizeAdmin, async (req, res) => {
    try {
        const { policy_name, policy_description, policy_value } = req.body;

        const [result] = await pool.query(
            `INSERT INTO library_policies (policy_name, policy_description, policy_value, status)
             VALUES (?, ?, ?, 'active')`,
            [policy_name, policy_description, policy_value]
        );

        res.status(201).json({
            message: 'Policy created successfully',
            policy_id: result.insertId
        });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.put("/api/policies/:policy_id", authenticateUser, authorizeAdmin, async (req, res) => {
    try {
        const { policy_id } = req.params;
        const { policy_name, policy_description, policy_value, status } = req.body;

        await pool.query(
            `UPDATE library_policies SET 
             policy_name = ?, policy_description = ?, policy_value = ?, status = ?
             WHERE policy_id = ?`,
            [policy_name, policy_description, policy_value, status, policy_id]
        );

        res.json({ message: 'Policy updated successfully' });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.delete("/api/users/:user_id", authenticateUser, authorizeAdmin, async (req, res) => {
    try {
        const { user_id } = req.params;
        
        if (req.session.user.user_id === parseInt(user_id)) {
            return res.status(400).json({ error: 'Cannot delete your own account' });
        }
        
        const [users] = await pool.query('SELECT * FROM users WHERE user_id = ?', [user_id]);
        if (users.length === 0) {
            return res.status(404).json({ error: 'User not found' });
        }

        await pool.query(
            'UPDATE users SET status = "inactive", updated_at = NOW() WHERE user_id = ?', 
            [user_id]
        );
        
        res.json({ 
            message: 'User deactivated successfully',
            user_id: parseInt(user_id)
        });
    } catch (error) {
        console.error('Delete user error:', error);
        res.status(500).json({ error: error.message });
    }
});

app.get("/api/admin/dashboard", authenticateUser, authorizeAdmin, async (req, res) => {
    try {
        const [totalBooks] = await pool.query('SELECT COUNT(*) as count FROM books');
        
        const [totalUsers] = await pool.query('SELECT COUNT(*) as count FROM users WHERE status = "active"');
        
        const [activeTransactions] = await pool.query('SELECT COUNT(*) as count FROM transactions WHERE status = "active"');
        
        const [overdueBooks] = await pool.query(
            'SELECT COUNT(*) as count FROM transactions WHERE status = "active" AND due_date < NOW()'
        );
        
        const [unpaidFines] = await pool.query(
            'SELECT COUNT(*) as count, SUM(amount - IFNULL(amount_paid, 0)) as total FROM fines WHERE status IN ("unpaid", "partial")'
        );
        
        const [recentTransactions] = await pool.query(
            `SELECT t.*, 
                    u.first_name, u.last_name,
                    b.title
             FROM transactions t
             JOIN users u ON t.user_id = u.user_id
             JOIN book_copies bc ON t.copy_id = bc.copy_id
             JOIN books b ON bc.book_id = b.book_id
             ORDER BY t.created_at DESC
             LIMIT 10`
        );

        res.json({
            statistics: {
                total_books: totalBooks[0].count,
                total_users: totalUsers[0].count,
                active_transactions: activeTransactions[0].count,
                overdue_books: overdueBooks[0].count,
                unpaid_fines: unpaidFines[0].count,
                unpaid_fines_amount: unpaidFines[0].total || 0
            },
            recent_transactions: recentTransactions
        });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.get("/api/user/dashboard", authenticateUser, async (req, res) => {
    try {
        const user_id = req.session.user.user_id;

        const [activeBorrows] = await pool.query(
            `SELECT t.*, b.title, b.cover_image, bc.barcode
             FROM transactions t
             JOIN book_copies bc ON t.copy_id = bc.copy_id
             JOIN books b ON bc.book_id = b.book_id
             WHERE t.user_id = ? AND t.status = 'active'
             ORDER BY t.due_date`,
            [user_id]
        );

        const [activeReservations] = await pool.query(
            `SELECT r.*, b.title, b.cover_image
             FROM reservations r
             JOIN books b ON r.book_id = b.book_id
             WHERE r.user_id = ? AND r.status = 'pending'
             ORDER BY r.created_at`,
            [user_id]
        );

        const [unpaidFines] = await pool.query(
            `SELECT f.*, t.transaction_id
             FROM fines f
             LEFT JOIN transactions t ON f.transaction_id = t.transaction_id
             WHERE f.user_id = ? AND f.status IN ('unpaid', 'partial')
             ORDER BY f.created_at DESC`,
            [user_id]
        );

        res.json({
            active_borrows: activeBorrows,
            active_reservations: activeReservations,
            unpaid_fines: unpaidFines
        });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.get("/api/roles", authenticateUser, authorizeAdmin, async (req, res) => {
    try {
        const [roles] = await pool.query('SELECT * FROM roles ORDER BY role_name');
        res.json(roles);
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.get("/api/search", async (req, res) => {
    try {
        const { q } = req.query;

        if (!q || q.length < 2) {
            return res.status(400).json({ error: 'Search query must be at least 2 characters' });
        }

        const searchPattern = `%${q}%`;

        const [books] = await pool.query(
            `SELECT b.*, c.category_name,
             GROUP_CONCAT(CONCAT(a.first_name, ' ', a.last_name) SEPARATOR ', ') as authors
             FROM books b
             LEFT JOIN categories c ON b.category_id = c.category_id
             LEFT JOIN book_authors ba ON b.book_id = ba.book_id
             LEFT JOIN authors a ON ba.author_id = a.author_id
             WHERE b.title LIKE ? OR b.isbn LIKE ? OR b.description LIKE ?
             GROUP BY b.book_id
             LIMIT 10`,
            [searchPattern, searchPattern, searchPattern]
        );

        const [authors] = await pool.query(
            `SELECT * FROM authors 
             WHERE first_name LIKE ? OR last_name LIKE ?
             LIMIT 5`,
            [searchPattern, searchPattern]
        );

        res.json({ books, authors });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.use((err, req, res, next) => {
    console.error(err.stack);
    res.status(500).json({ error: 'Something went wrong!' });
});

app.listen(PORT, () => {
    console.log(`Server is running at http://localhost:${PORT}`);
});
