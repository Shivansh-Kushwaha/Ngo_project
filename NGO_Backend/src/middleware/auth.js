const jwt = require('jsonwebtoken');
const User = require('../models/user'); // Uncomment this

const auth = async (req, res, next) => {
  try {
    const token = req.cookies.token;
    
    if (!token) {
      return res.status(401).json({ message: "Access Denied - No token found" });
    }
    
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    
    if (!decoded) {
      return res.status(401).json({ message: "Unauthorized - Invalid token" });
    }

    // Fix: Use 'decoded.id' instead of 'decoded.userId'
    const user = await User.findById(decoded.id).select("-password");

    if (!user) {
      return res.status(401).json({ message: "User not found" });
    }

    // Set both user object and decoded info
    req.user = decoded;
    req.userDoc = user; // Optional: full user document

    next();
  } catch (error) {
    console.log('Auth error:', error.message); // Add logging
    // res.status(401).json({ message: "Invalid Token" });
  }
};

const adminOnly = async (req, res, next) => {
  // Fix: Use 'req.user.role' instead of 'req.role'
  if (req.user.role != 'admin') {
    return res.status(403).json({ message: "Admins only" });
  }
  next();
};

module.exports = { auth, adminOnly };
