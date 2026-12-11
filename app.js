const express = require('express'),
      expSession = require('express-session'),
      app = express(),
      mongoose = require('mongoose'),
      passport = require('passport'),
      bodyParser = require('body-parser'),
      LocalStrategy = require('passport-local'),
      User = require('./models/user');

const mongoSanitize = require('express-mongo-sanitize');
const { rateLimit } = require('express-rate-limit');
const xss = require('xss-clean');
const helmet = require('helmet');

//=======================
//      DATABASE
//=======================

mongoose.connect("mongodb://127.0.0.1:27017/auth_demo")
    .then(() => console.log("MongoDB Connected"))
    .catch(err => console.log(err));

//=======================
//      SESSION
//=======================

app.use(expSession({
    secret: "mysecret",
    resave: false,
    saveUninitialized: true,
    cookie: {
        httpOnly: true,
        secure: false,
        maxAge: 10 * 60 * 1000
    }
}));

//=======================
//      PASSPORT
//=======================

passport.serializeUser(User.serializeUser());
passport.deserializeUser(User.deserializeUser());

passport.use(new LocalStrategy(User.authenticate()));

app.set("view engine", "ejs");

// Preventing DOS Attacks - Body Parser

app.use(bodyParser.urlencoded({
    extended: true,
    limit: '10kb'
}));

app.use(express.json({ limit: '10kb' }));

app.use(passport.initialize());
app.use(passport.session());

//=======================
//      O W A S P
//=======================

// Preventing NoSQL Injection Attacks
app.use(mongoSanitize());

// Preventing Brute Force & DOS Attacks
const limit = rateLimit({
    max: 100,
    windowMs: 60 * 60 * 1000,
    message: 'Too many requests'
});

app.use('/login', limit);

// Data Sanitization against XSS attacks
app.use(xss());

// Helmet Security
app.use(helmet());

app.use(express.static("public"));

//=======================
//      R O U T E S
//=======================

// Home Route

app.get("/", (req, res) => {
    res.render("home", {
        user: req.user
    });
});

// Registration Page

app.get("/register", (req, res) => {
    res.render("register", {
        error: ""
    });
});

// Registration Validation

app.post("/register", (req, res) => {

    const { username, password, email, phone } = req.body;

    // Username validation

    const usernamePattern = /^[a-zA-Z0-9_]{5,}$/;

    if (typeof username !== "string" ||
        !usernamePattern.test(username)) {

        return res.render("register", {
            error: "Username must contain at least 5 letters, numbers or underscores."
        });
    }

    // Password validation

    const passwordPattern =
        /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9\s]).{8,}$/;

    if (typeof password !== "string" ||
        !passwordPattern.test(password)) {

        return res.render("register", {
            error: "Password must contain at least 8 characters, uppercase, lowercase, number and special character."
        });
    }

    User.register(
        new User({
            username: username,
            email: email,
            phone: phone
        }),
        password,
        function(err, user) {

            if (err) {
                console.log(err);

                return res.render("register", {
                    error: "Registration failed. Try another username."
                });
            }

            res.redirect("/login");
        }
    );
});

// Login Page

app.get("/login", (req, res) => {
    res.render("login", {
        error: ""
    });
});

// Login Authentication

app.post("/login", passport.authenticate("local", {
    successRedirect: "/userprofile",
    failureRedirect: "/login"
}));

// Authentication Middleware

function isLoggedIn(req, res, next) {

    if (req.isAuthenticated()) {
        return next();
    }

    res.redirect("/login");
}

// User Profile

app.get("/userprofile", isLoggedIn, (req, res) => {
    res.render("userprofile", {
        user: req.user
    });
});

// Logout

app.get("/logout", (req, res, next) => {

    req.logout(function(err) {

        if (err) {
            return next(err);
        }

        res.redirect("/");
    });
});

//=======================
//      SERVER
//=======================

app.listen(3000, () => {
    console.log("Server Started At Port 3000");
});