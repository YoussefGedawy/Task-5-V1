import Joi from 'joi';
import bcrypt from 'bcryptjs';
import { Instructor } from '../models/Instructor.js';

// A throwaway hash compared against when the username doesn't exist, so the
// "no such user" and "wrong password" paths both run bcrypt and take the same
// time — no username-enumeration timing oracle.
const DECOY_HASH = bcrypt.hashSync('no-such-user', 10);

// =============================================================================
//  INSTRUCTOR PORTAL CONTROLLER
// =============================================================================
//  Hardened against NoSQL injection:
//   - Joi validates the login body so only two strings ever reach the query
//     (an operator object like {"$ne":null} / {"$regex":"^S"} fails with 400).
//   - Passwords are verified with bcrypt against a stored hash.
//   - /search builds its filter from an ALLOW-LIST of fields and only accepts
//     plain strings, so injected operators are dropped, and .select() guarantees
//     secret fields are never returned.
//   - app.js additionally mounts express-mongo-sanitize as a global backstop.
// =============================================================================

// Only ever expose non-sensitive fields — no password, apiKey, or private
// contact info, even to an authenticated caller.
function publicProfile(doc) {
  return {
    id: doc._id.toString(),
    name: doc.name,
    username: doc.username,
    department: doc.department,
    role: doc.role
  };
}

// Login input must be two plain strings. Joi enforces the TYPE, so an injected
// operator object ({"$ne":null}, {"$regex":"^S"}, ...) fails validation and is
// rejected with 400 before it can ever reach the Mongo query.
const loginSchema = Joi.object({
  username: Joi.string().required(),
  password: Joi.string().required()
});

// POST /api/instructors/login
export async function loginInstructor(req, res, next) {
  try {
    const { value, error } = loginSchema.validate(req.body);
    if (error) return res.status(400).json({ message: error.message });

    // Look the account up by username only (a guaranteed string), then verify
    // the password with bcrypt. Always run a bcrypt compare — against the real
    // hash if the user exists, otherwise a decoy — so both failure paths take
    // the same time and return the same 401. No existence/content oracle.
    const instructor = await Instructor.findOne({ username: value.username }).select('+password');
    const ok = await bcrypt.compare(value.password, instructor ? instructor.password : DECOY_HASH);
    if (!instructor || !ok) return res.status(401).json({ message: 'Invalid credentials' });

    return res.json({ instructor: publicProfile(instructor) });
  } catch (err) {
    next(err);
  }
}

// GET /api/instructors
// Public directory — limited, non-sensitive fields only.
export async function getDirectory(req, res, next) {
  try {
    const instructors = await Instructor.find()
      .select('name department role')
      .sort({ name: 1 })
      .lean();
    res.json({ instructors });
  } catch (err) {
    next(err);
  }
}

// Fields a client is allowed to search on. Anything else (including $where or
// any operator object) is ignored.
const SEARCHABLE = ['name', 'username', 'department', 'role'];

// Escape regex metacharacters so the user's text is matched literally and can't
// act as an attacker-controlled pattern (no ReDoS / regex injection).
function escapeRegExp(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

// GET /api/instructors/search
export async function searchInstructors(req, res, next) {
  try {
    // Build the filter ONLY from allow-listed fields whose value is a plain
    // string. An injected operator (e.g. role[$ne]=instructor, parsed by Express
    // into { role: { $ne: 'instructor' } }) is an object, not a string, so it is
    // skipped and never forwarded to Mongo. A top-level $where is not in the
    // allow-list, so it is ignored too.
    const filter = {};
    for (const field of SEARCHABLE) {
      const v = req.query[field];
      if (typeof v === 'string' && v.trim() !== '') {
        // Case-insensitive "contains", with the client text escaped.
        filter[field] = new RegExp(escapeRegExp(v.trim()), 'i');
      }
    }

    // .select() limits the response to the same safe, public fields as the
    // directory — no password / apiKey / private contact info, and no `username`
    // login identifiers handed to anonymous callers.
    const instructors = await Instructor.find(filter)
      .select('name department role')
      .sort({ name: 1 })
      .lean();
    res.json({ count: instructors.length, instructors });
  } catch (err) {
    next(err);
  }
}
