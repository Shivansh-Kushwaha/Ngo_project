const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const User = require('../models/user');
const { auth, adminOnly } = require('../middleware/auth');
const router = express.Router();

// Register (volunteer / intern / admin)
router.post('/register', async (req, res) => {
  const { name, email, role, password } = req.body;
  try {
    const userExists = await User.findOne({ email });
    if (userExists) return res.status(400).json({ message: "User already exists" });

    const user = new User({ name, email, role, password });
    await user.save();
    res.status(201).json({ message: "User registered" });
  } catch (e) {
    res.status(500).json({ message: "Server error" });
  }
});

// Login
router.post('/login', async (req, res) => {
  const { email, password } = req.body;
  try {
    const user = await User.findOne({ email });
    if (!user) return res.status(400).json({ message: "Invalid credentials" });

    const isMatch = await bcrypt.compare(password, user.password);
    if (!isMatch) return res.status(400).json({ message: "Invalid credentials" });

    const token = jwt.sign({ id: user._id, role: user.role}, process.env.JWT_SECRET, {
      expiresIn: '1h'
    });
    res.cookie('token', token, {
        maxAge: 3600*1000,//millisecond
        httpOnly: true,//prevent xss attack cross site scripting attacks
        sameSite: "strict",//CSRF attacks cross site request forgery attacks 
        secure: process.env.NODE_ENV!=="development"
    });
    res.json({message: "Login successful",
      user: {
        id: user._id,
        name: user.name,
        email: user.email,
        role: user.role
      }});
  } catch (e) {
    res.status(500).json({ message: "Server error" });
  }
});

// Admin-only: View all users
router.get('/users', auth, adminOnly, async (req, res) => {
  try {
    const users = await User.find({}, '-password'); // Exclude password
    res.json(users);
  } catch (e) {
    res.status(500).json({ message: "Server error" });
  }
});

router.post('/logout',async (req, res) => {
    try {
        res.clearCookie('token');
        res.status(200).json({ message: "Logged out successfully" });
    } catch (error) {
        console.log("Error in loging out", error.message);
        res.status(500).json({ message: "Internal server error" });
    }
});

// Get current user profile
router.get('/profile', auth, async (req, res) => {
  try {
    const user = await User.findById(req.user.id).select('-password');
    res.json(user);
  } catch (e) {
    res.status(500).json({ message: "Server error" });
  }
});

module.exports = router;
