import express from "express";
import cors from "cors";
import "dotenv/config";
import { MongoClient, ObjectId } from "mongodb";
import Stripe from "stripe";
import { jwtVerify } from "jose";

const app = express();
const port = process.env.PORT || 5000;
const clientUrl = process.env.CLIENT_URL || "http://localhost:3000";
const jwtKey = process.env.JWT_SECRET
  ? new TextEncoder().encode(process.env.JWT_SECRET)
  : null;

const stripe = process.env.STRIPE_SECRET_KEY
  ? new Stripe(process.env.STRIPE_SECRET_KEY)
  : null;

// middleware
app.use(cors({ origin: clientUrl.split(",").map((o) => o.trim()) }));

// Better Auth stores its user in the singular "user" collection.
// Business collections follow the same naming idea.
export const collections = {};

export async function connectToMongoDB() {
  if (!process.env.MONGODB_URI) {
    console.warn(
      "MONGODB_URI is not set — health route works, DB routes will not.",
    );
    return null;
  }
  const client = new MongoClient(process.env.MONGODB_URI);
  try {
    await client.connect();
    console.log("You successfully connected to MongoDB!");
    return client;
  } catch (err) {
    console.error("Failed to connect to MongoDB:", err.message);
    return null;
  }
}

const connectedClient = await connectToMongoDB();
let database = null;
if (connectedClient) {
  database = connectedClient.db("pizzahubdb");
  collections.users = database.collection("user");
  collections.sessions = database.collection("session");
  collections.accounts = database.collection("account");
  collections.menuItems = database.collection("menuItems");
  collections.orders = database.collection("orders");
  collections.transactions = database.collection("transactions");
}

// Saves the transaction and turns Premium on for 30 days.
// Returns false when this session was already processed, so a repeated
// webhook (or a success-page verify) never extends the period twice.
async function activatePremiumFromCheckout(checkoutSession) {
  const existing = await collections.transactions.findOne({
    stripeSessionId: checkoutSession.id,
  });
  if (existing) return false;

  await collections.transactions.insertOne({
    vendorId: checkoutSession.metadata.vendorId,
    plan: "premium",
    amount: (checkoutSession.amount_total ?? 0) / 100,
    currency: checkoutSession.currency ?? "usd",
    stripeSessionId: checkoutSession.id,
    stripeSubscriptionId: checkoutSession.subscription ?? null,
    status: checkoutSession.payment_status,
    createdAt: new Date(),
  });

  await collections.users.updateOne(
    { _id: new ObjectId(checkoutSession.metadata.vendorId) },
    {
      $set: {
        subscriptionPlan: "premium",
        subscriptionExpiresAt: new Date(Date.now() + 30 * 24 * 60 * 60 * 1000),
      },
    },
  );
  return true;
}

// Stripe webhook — registered before express.json() because signature
// verification needs the raw request body. This is the only place that
// activates Premium; the browser success page never does.
app.post(
  "/stripe-webhook",
  express.raw({ type: "application/json" }),
  async (req, res) => {
    const webhookSecret = process.env.STRIPE_WEBHOOK_SECRET;
    if (!stripe || !webhookSecret) {
      return res
        .status(500)
        .send({ message: "Stripe webhook is not configured" });
    }

    let event;
    try {
      event = stripe.webhooks.constructEvent(
        req.body,
        req.headers["stripe-signature"],
        webhookSecret,
      );
    } catch (err) {
      console.error("Webhook signature verification failed:", err.message);
      return res.status(400).send(`Webhook Error: ${err.message}`);
    }

    try {
      // Snapshot events carry the full Checkout Session in data.object.
      // Thin events only carry a reference to it, so fetch the session
      // from Stripe in that case and handle both shapes the same way.
      const eventObject = event.data?.object;
      const relatedId =
        eventObject?.related_object?.id || event.related_object?.id;
      const isCheckoutCompleted =
        event.type?.includes("checkout.session.completed") ||
        relatedId?.startsWith("cs_");

      if (isCheckoutCompleted) {
        let checkoutSession =
          eventObject?.object === "checkout.session" ? eventObject : null;
        const sessionId = checkoutSession?.id || relatedId;

        if (!checkoutSession && sessionId) {
          checkoutSession = await stripe.checkout.sessions.retrieve(sessionId);
        }

        const vendorId = checkoutSession?.metadata?.vendorId;

        if (checkoutSession?.payment_status === "paid" && vendorId) {
          await activatePremiumFromCheckout(checkoutSession);
        }
      }
      res.send({ received: true });
    } catch (err) {
      console.error("Webhook handler failed:", err);
      res.status(500).send({ message: "Webhook handler failed" });
    }
  },
);

app.use(express.json());

// Verifies the signed JWT sent by the client, then loads the current
// user from the database onto req.user. Invalid or expired tokens get
// 401; blocked accounts get 403. Use it before any protected route.
const verifyToken = async (req, res, next) => {
  const authHeader = req.headers.authorization;
  const token = authHeader?.startsWith("Bearer ")
    ? authHeader.slice(7).trim()
    : "";
  if (!token) {
    return res.status(401).send({ message: "Unauthorized" });
  }

  if (!jwtKey) {
    console.error("JWT_SECRET is not set; protected routes are unavailable.");
    return res.status(500).send({ message: "Server auth is not configured" });
  }
  if (!collections.users) {
    return res.status(500).send({ message: "Database not connected" });
  }

  let payload;
  try {
    ({ payload } = await jwtVerify(token, jwtKey));
  } catch {
    return res.status(401).send({ message: "Unauthorized" });
  }

  if (!payload.sub || !ObjectId.isValid(payload.sub)) {
    return res.status(401).send({ message: "Unauthorized" });
  }

  const user = await collections.users.findOne({
    _id: new ObjectId(payload.sub),
  });
  if (!user) {
    return res.status(401).send({ message: "Unauthorized" });
  }

  if (user.isBlocked) {
    return res.status(403).send({ message: "Forbidden" });
  }

  req.user = user;
  next();
};

// Role gates — must run AFTER verifyToken, which sets req.user.
const verifyCustomer = (req, res, next) => {
  if (!req.user || req.user.role !== "customer") {
    return res.status(403).send({ message: "Forbidden" });
  }
  next();
};

const verifyVendor = (req, res, next) => {
  if (!req.user || req.user.role !== "vendor") {
    return res.status(403).send({ message: "Forbidden" });
  }
  next();
};

const verifyAdmin = (req, res, next) => {
  if (!req.user || req.user.role !== "admin") {
    return res.status(403).send({ message: "Forbidden" });
  }
  next();
};

app.get("/", (req, res) => {
  res.send("PizzaHub server is running");
});

app.get("/health", (req, res) => {
  res.send({
    status: "ok",
    database: database ? "connected" : "not connected",
  });
});

// users related apis

// Only these fields can be changed from the profile page. Role,
// subscription and blocked status are never taken from the client.
app.patch("/users/profile", verifyToken, async (req, res) => {
  const allowedFields = ["name", "image", "businessName"];
  const updates = {};

  for (const field of allowedFields) {
    const value = req.body?.[field];
    if (value === undefined) continue;
    if (typeof value !== "string" || !value.trim()) {
      return res.status(400).send({ message: `Invalid ${field}` });
    }
    updates[field] = value.trim();
  }

  if (Object.keys(updates).length === 0) {
    return res.status(400).send({ message: "Nothing to update" });
  }

  const query = { _id: new ObjectId(req.user._id) };
  const result = await collections.users.updateOne(query, { $set: updates });
  res.send(result);
});

// Admin only: list users, optionally search by name/email
// and filter by role and subscription plan.
app.get("/users", verifyToken, verifyAdmin, async (req, res) => {
  const role = req.query.role;
  if (role && !["vendor", "customer", "admin"].includes(role)) {
    return res.status(400).send({ message: "Invalid role" });
  }

  const plan = req.query.plan;
  if (plan && !["premium", "free"].includes(plan)) {
    return res.status(400).send({ message: "Invalid plan" });
  }

  const query = {};
  if (role) {
    query.role = role;
  }
  if (plan) {
    query.subscriptionPlan = plan;
  }
  if (req.query.search) {
    query.$or = [
      { name: { $regex: req.query.search, $options: "i" } },
      { email: { $regex: req.query.search, $options: "i" } },
    ];
  }

  const page = Math.max(1, parseInt(req.query.page) || 1);
  const limit = Math.min(50, Math.max(1, parseInt(req.query.limit) || 10));

  const total = await collections.users.countDocuments(query);
  const cursor = collections.users
    .find(query)
    .sort({ createdAt: -1 })
    .skip((page - 1) * limit)
    .limit(limit);
  const users = await cursor.toArray();

  res.send({
    users,
    total,
    page,
    limit,
    totalPages: Math.ceil(total / limit),
  });
});

// Admin only: block or unblock a user. Blocked users are rejected
// by verifyToken, so they lose access to protected routes at once.
app.patch("/users/:id/block", verifyToken, verifyAdmin, async (req, res) => {
  const { id } = req.params;
  if (!ObjectId.isValid(id)) {
    return res.status(400).send({ message: "Invalid user id" });
  }
  if (typeof req.body?.isBlocked !== "boolean") {
    return res.status(400).send({ message: "isBlocked must be true or false" });
  }
  if (id === req.user._id.toString()) {
    return res
      .status(400)
      .send({ message: "You cannot block your own account" });
  }

  const query = { _id: new ObjectId(id) };
  const updatedDoc = { $set: { isBlocked: req.body.isBlocked } };
  const result = await collections.users.updateOne(query, updatedDoc);

  if (result.matchedCount === 0) {
    return res.status(404).send({ message: "User not found" });
  }
  res.send(result);
});

// Admin only: permanently delete a user together with their
// auth sessions and accounts, so any old token stops working.
app.delete("/users/:id", verifyToken, verifyAdmin, async (req, res) => {
  const { id } = req.params;
  if (!ObjectId.isValid(id)) {
    return res.status(400).send({ message: "Invalid user id" });
  }
  if (id === req.user._id.toString()) {
    return res
      .status(400)
      .send({ message: "You cannot delete your own account" });
  }

  const query = { _id: new ObjectId(id) };
  const result = await collections.users.deleteOne(query);
  if (result.deletedCount === 0) {
    return res.status(404).send({ message: "User not found" });
  }

  await collections.sessions.deleteMany({ userId: id });
  if (collections.accounts) {
    await collections.accounts.deleteMany({ userId: id });
  }

  res.send(result);
});

// Admin only: change any user's role from the admin panel.
app.patch("/users/:id/role", verifyToken, verifyAdmin, async (req, res) => {
  const { id } = req.params;
  if (!ObjectId.isValid(id)) {
    return res.status(400).send({ message: "Invalid user id" });
  }

  const { role } = req.body ?? {};
  if (!["vendor", "customer", "admin"].includes(role)) {
    return res.status(400).send({ message: "Invalid role" });
  }
  if (id === req.user._id.toString()) {
    return res.status(400).send({ message: "You cannot change your own role" });
  }

  const query = { _id: new ObjectId(id) };
  const updatedDoc = { $set: { role } };
  const result = await collections.users.updateOne(query, updatedDoc);

  if (result.matchedCount === 0) {
    return res.status(404).send({ message: "User not found" });
  }
  res.send(result);
});

// menuItems related apis

const menuCategories = [
  "Classic Pizzas",
  "Vegetarian Pizzas",
  "Meat Lovers",
  "Specialty / Gourmet Pizzas",
  "Sides & Appetizers",
  "Beverages & Desserts",
];

const isPremiumActive = (user) =>
  user.subscriptionPlan === "premium" &&
  user.subscriptionExpiresAt &&
  new Date(user.subscriptionExpiresAt) > new Date();

const escapeRegExp = (text) => text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

const roundRating = (value) => Math.round(value * 10) / 10;

// Reviews live inside each menu item so the four business collections
// stay the same. Public lists get only the summary, while the item
// details endpoint also receives the sanitized review list.
function itemWithRating(item, { includeReviews = false } = {}) {
  const reviews = Array.isArray(item.reviews) ? item.reviews : [];
  const ratingCount =
    typeof item.ratingCount === "number" ? item.ratingCount : reviews.length;
  const ratingAvg =
    typeof item.ratingAvg === "number"
      ? item.ratingAvg
      : reviews.length > 0
        ? roundRating(
            reviews.reduce((sum, review) => sum + (review.rating ?? 0), 0) /
              reviews.length,
          )
        : 0;

  const { reviews: _reviews, ...rest } = item;
  const shaped = { ...rest, ratingAvg, ratingCount };

  if (!includeReviews) return shaped;

  shaped.reviews = [...reviews]
    .sort(
      (a, b) =>
        new Date(b.updatedAt ?? b.createdAt ?? 0) -
        new Date(a.updatedAt ?? a.createdAt ?? 0),
    )
    .map((review) => ({
      _id: review._id?.toString?.() ?? review.id ?? "",
      customerId: review.customerId,
      name: review.name,
      image: review.image ?? null,
      rating: review.rating,
      comment: review.comment ?? "",
      photos: Array.isArray(review.photos) ? review.photos : [],
      createdAt: review.createdAt,
      updatedAt: review.updatedAt ?? review.createdAt,
    }));

  return shaped;
}

async function withVendorInfo(items) {
  const cache = new Map();
  return Promise.all(
    items.map(async (item) => {
      if (!cache.has(item.vendorId)) {
        let vendor = null;
        if (ObjectId.isValid(item.vendorId)) {
          const found = await collections.users.findOne(
            { _id: new ObjectId(item.vendorId) },
            {
              projection: {
                name: 1,
                email: 1,
                image: 1,
                businessName: 1,
                subscriptionPlan: 1,
                subscriptionExpiresAt: 1,
              },
            },
          );
          if (found) {
            vendor = {
              name: found.name,
              email: found.email,
              image: found.image,
              businessName: found.businessName,
              subscriptionPlan: found.subscriptionPlan,
              subscriptionExpiresAt: found.subscriptionExpiresAt,
            };
          }
        }
        cache.set(item.vendorId, vendor);
      }
      return { ...item, vendor: cache.get(item.vendorId) };
    }),
  );
}

// Public: approved items only, with search, category/location/vendor
// filters and price sorting.
app.get("/menu-items", async (req, res) => {
  try {
    const query = { status: "approved" };

    if (req.query.search) {
      query.itemName = {
        $regex: escapeRegExp(req.query.search),
        $options: "i",
      };
    }
    if (req.query.category) {
      query.category = req.query.category;
    }
    if (req.query.location) {
      query.location = req.query.location;
    }
    if (req.query.vendorId) {
      if (!ObjectId.isValid(req.query.vendorId)) {
        return res.status(400).send({ message: "Invalid vendor id" });
      }
      query.vendorId = req.query.vendorId;
    }

    let sort = { createdAt: -1 };
    if (req.query.sort === "price-asc") sort = { price: 1 };
    if (req.query.sort === "price-desc") sort = { price: -1 };

    const cursor = collections.menuItems.find(query).sort(sort);
    const items = await cursor.toArray();
    res.send(
      await withVendorInfo(items.map((item) => itemWithRating(item))),
    );
  } catch (err) {
    console.error("Get menu items failed:", err);
    res
      .status(500)
      .send({ message: "Could not load menu items. Please try again." });
  }
});

// Public: homepage featured items — premium vendors first,
// topped up with the newest approved items to reach 6.
app.get("/menu-items/featured", async (req, res) => {
  try {
    const premiumVendors = await collections.users
      .find({ subscriptionPlan: "premium" })
      .toArray();
    const premiumIds = premiumVendors
      .filter(isPremiumActive)
      .map((vendor) => vendor._id.toString());

    let featured = [];
    if (premiumIds.length > 0) {
      featured = await collections.menuItems
        .find({ status: "approved", vendorId: { $in: premiumIds } })
        .sort({ createdAt: -1 })
        .limit(6)
        .toArray();
    }

    if (featured.length < 6) {
      const featuredIds = featured.map((item) => item._id);
      const fill = await collections.menuItems
        .find({ status: "approved", _id: { $nin: featuredIds } })
        .sort({ createdAt: -1 })
        .limit(6 - featured.length)
        .toArray();
      featured = [...featured, ...fill];
    }

    res.send(
      await withVendorInfo(featured.map((item) => itemWithRating(item))),
    );
  } catch (err) {
    console.error("Get featured menu items failed:", err);
    res
      .status(500)
      .send({ message: "Could not load featured items. Please try again." });
  }
});

// Vendor only: create a menu item. New items stay pending until
// an admin approves them. Free vendors can have at most 3 active
// (approved) items; Premium vendors are unlimited.
app.post("/menu-items", verifyToken, verifyVendor, async (req, res) => {
  try {
    const { itemName, category, description, price, location, images } =
      req.body ?? {};

    if (typeof itemName !== "string" || !itemName.trim()) {
      return res.status(400).send({ message: "Item name is required" });
    }
    if (!menuCategories.includes(category)) {
      return res.status(400).send({ message: "Invalid category" });
    }
    if (typeof description !== "string" || !description.trim()) {
      return res.status(400).send({ message: "Description is required" });
    }
    if (typeof price !== "number" || !Number.isFinite(price) || price <= 0) {
      return res
        .status(400)
        .send({ message: "Price must be a number greater than 0" });
    }
    if (typeof location !== "string" || !location.trim()) {
      return res.status(400).send({ message: "Location is required" });
    }
    if (
      !Array.isArray(images) ||
      images.length === 0 ||
      images.some((url) => typeof url !== "string" || !url.trim())
    ) {
      return res
        .status(400)
        .send({ message: "At least one image is required" });
    }

    const vendorId = req.user._id.toString();

    if (!isPremiumActive(req.user)) {
      const activeItems = await collections.menuItems.countDocuments({
        vendorId,
        status: "approved",
      });
      if (activeItems >= 3) {
        return res.status(403).send({
          message:
            "Free plan allows up to 3 active items. Upgrade to Premium to publish unlimited items.",
        });
      }
    }

    const menuItem = {
      vendorId,
      itemName: itemName.trim(),
      category,
      description: description.trim(),
      price,
      location: location.trim(),
      images,
      status: "pending",
      ratingAvg: 0,
      ratingCount: 0,
      reviews: [],
      createdAt: new Date(),
    };

    const result = await collections.menuItems.insertOne(menuItem);
    res.send(result);
  } catch (err) {
    console.error("Create menu item failed:", err);
    res
      .status(500)
      .send({ message: "Could not create menu item. Please try again." });
  }
});

// Vendor only: the vendor's own items, whatever their status.
// Defined before /menu-items/:id so "my-items" isn't read as an id.
app.get("/menu-items/my-items", verifyToken, verifyVendor, async (req, res) => {
  try {
    const query = { vendorId: req.user._id.toString() };
    const cursor = collections.menuItems.find(query).sort({ createdAt: -1 });
    const result = await cursor.toArray();
    res.send(result.map((item) => itemWithRating(item)));
  } catch (err) {
    console.error("Get my menu items failed:", err);
    res
      .status(500)
      .send({ message: "Could not load your menu items. Please try again." });
  }
});

// Public: single approved item by id. Pending, rejected and
// inactive items are treated as not found here.
app.get("/menu-items/:id", async (req, res) => {
  try {
    const { id } = req.params;
    if (!ObjectId.isValid(id)) {
      return res.status(400).send({ message: "Invalid item id" });
    }

    const item = await collections.menuItems.findOne({ _id: new ObjectId(id) });
    if (!item || item.status !== "approved") {
      return res.status(404).send({ message: "Menu item not found" });
    }

    const [result] = await withVendorInfo([
      itemWithRating(item, { includeReviews: true }),
    ]);
    res.send(result);
  } catch (err) {
    console.error("Get menu item failed:", err);
    res
      .status(500)
      .send({ message: "Could not load this item. Please try again." });
  }
});

// Customer only: rate an approved item after an order for it has been
// accepted. Each customer has one review per item; submitting again
// updates it. Ratings live inside the menu item document.
app.post(
  "/menu-items/:id/reviews",
  verifyToken,
  verifyCustomer,
  async (req, res) => {
    try {
      const { id } = req.params;
      if (!ObjectId.isValid(id)) {
        return res.status(400).send({ message: "Invalid item id" });
      }

      const { rating, comment, photos } = req.body ?? {};
      if (!Number.isInteger(rating) || rating < 1 || rating > 5) {
        return res
          .status(400)
          .send({ message: "Rating must be a whole number from 1 to 5" });
      }
      if (comment !== undefined && typeof comment !== "string") {
        return res.status(400).send({ message: "Invalid comment" });
      }
      const cleanComment = (comment ?? "").trim();
      if (cleanComment.length > 500) {
        return res
          .status(400)
          .send({ message: "Comment can be at most 500 characters" });
      }
      if (photos !== undefined && !Array.isArray(photos)) {
        return res.status(400).send({ message: "Invalid photos" });
      }
      const cleanPhotos = photos ?? [];
      if (cleanPhotos.length > 3) {
        return res
          .status(400)
          .send({ message: "You can attach up to 3 photos" });
      }
      if (
        cleanPhotos.some(
          (url) => typeof url !== "string" || !/^https?:\/\//i.test(url),
        )
      ) {
        return res.status(400).send({ message: "Invalid photo URL" });
      }

      const item = await collections.menuItems.findOne({
        _id: new ObjectId(id),
      });
      if (!item || item.status !== "approved") {
        return res.status(404).send({ message: "Menu item not found" });
      }

      const customerId = req.user._id.toString();
      const acceptedOrder = await collections.orders.findOne({
        customerId,
        itemId: id,
        status: "accepted",
      });
      if (!acceptedOrder) {
        return res.status(403).send({
          message: "You can review this item after your order is accepted.",
        });
      }

      const reviews = Array.isArray(item.reviews) ? [...item.reviews] : [];
      const existingIndex = reviews.findIndex(
        (review) => review.customerId === customerId,
      );
      const now = new Date();

      if (existingIndex >= 0) {
        reviews[existingIndex] = {
          ...reviews[existingIndex],
          name: req.user.name,
          image: req.user.image ?? null,
          rating,
          comment: cleanComment,
          photos: cleanPhotos,
          updatedAt: now,
        };
      } else {
        reviews.push({
          _id: new ObjectId(),
          customerId,
          name: req.user.name,
          image: req.user.image ?? null,
          rating,
          comment: cleanComment,
          photos: cleanPhotos,
          createdAt: now,
          updatedAt: now,
        });
      }

      const ratingCount = reviews.length;
      const ratingAvg = roundRating(
        reviews.reduce((sum, review) => sum + review.rating, 0) / ratingCount,
      );

      await collections.menuItems.updateOne(
        { _id: new ObjectId(id) },
        { $set: { reviews, ratingAvg, ratingCount } },
      );

      const savedIndex = existingIndex >= 0 ? existingIndex : reviews.length - 1;
      const savedReview = reviews[savedIndex];
      res.send({
        success: true,
        updated: existingIndex >= 0,
        ratingAvg,
        ratingCount,
        review: {
          _id: savedReview._id?.toString?.() ?? "",
          customerId: savedReview.customerId,
          name: savedReview.name,
          image: savedReview.image ?? null,
          rating: savedReview.rating,
          comment: savedReview.comment ?? "",
          photos: savedReview.photos ?? [],
          createdAt: savedReview.createdAt,
          updatedAt: savedReview.updatedAt,
        },
      });
    } catch (err) {
      console.error("Submit review failed:", err);
      res
        .status(500)
        .send({ message: "Could not save your review. Please try again." });
    }
  },
);

// favorites related apis

// Customer only: the signed-in customer's favorite item ids, used to
// fill the heart buttons on menu cards and the item details page.
app.get("/favorites/ids", verifyToken, verifyCustomer, (req, res) => {
  const favorites = Array.isArray(req.user.favorites)
    ? req.user.favorites.filter((id) => typeof id === "string")
    : [];
  res.send(favorites);
});

// Customer only: all of the customer's favorited items that are still
// approved, enriched with vendor and rating info.
app.get("/favorites", verifyToken, verifyCustomer, async (req, res) => {
  try {
    const favoriteIds = Array.isArray(req.user.favorites)
      ? req.user.favorites.filter(
          (id) => typeof id === "string" && ObjectId.isValid(id),
        )
      : [];
    if (favoriteIds.length === 0) {
      return res.send([]);
    }

    const items = await collections.menuItems
      .find({
        _id: { $in: favoriteIds.map((id) => new ObjectId(id)) },
        status: "approved",
      })
      .toArray();
    const byId = new Map(items.map((item) => [item._id.toString(), item]));
    const ordered = favoriteIds
      .map((id) => byId.get(id))
      .filter(Boolean)
      .map((item) => itemWithRating(item));

    res.send(await withVendorInfo(ordered));
  } catch (err) {
    console.error("Get favorites failed:", err);
    res
      .status(500)
      .send({ message: "Could not load your favorites. Please try again." });
  }
});

// Customer only: add or remove an approved item from the customer's
// favorites. Newest favorites are kept first in the user document.
app.post(
  "/favorites/:itemId",
  verifyToken,
  verifyCustomer,
  async (req, res) => {
    try {
      const { itemId } = req.params;
      if (!ObjectId.isValid(itemId)) {
        return res.status(400).send({ message: "Invalid item id" });
      }

      const item = await collections.menuItems.findOne({
        _id: new ObjectId(itemId),
        status: "approved",
      });
      if (!item) {
        return res.status(404).send({ message: "Menu item not found" });
      }

      const current = Array.isArray(req.user.favorites)
        ? req.user.favorites
        : [];
      const isFavorite = current.includes(itemId);
      const nextFavorites = isFavorite
        ? current.filter((id) => id !== itemId)
        : [itemId, ...current.filter((id) => id !== itemId)];

      await collections.users.updateOne(
        { _id: req.user._id },
        { $set: { favorites: nextFavorites } },
      );

      res.send({ itemId, isFavorite: !isFavorite });
    } catch (err) {
      console.error("Toggle favorite failed:", err);
      res
        .status(500)
        .send({ message: "Could not update favorites. Please try again." });
    }
  },
);

// Vendor only: update own menu item. Status is never changed here —
// approval stays with the admin, availability uses the route below.
app.patch("/menu-items/:id", verifyToken, verifyVendor, async (req, res) => {
  try {
    const { id } = req.params;
    if (!ObjectId.isValid(id)) {
      return res.status(400).send({ message: "Invalid item id" });
    }

    const item = await collections.menuItems.findOne({ _id: new ObjectId(id) });
    if (!item) {
      return res.status(404).send({ message: "Menu item not found" });
    }
    if (item.vendorId !== req.user._id.toString()) {
      return res.status(403).send({ message: "Forbidden" });
    }

    const { itemName, category, description, price, location, images } =
      req.body ?? {};
    const updates = {};

    if (itemName !== undefined) {
      if (typeof itemName !== "string" || !itemName.trim()) {
        return res.status(400).send({ message: "Invalid item name" });
      }
      updates.itemName = itemName.trim();
    }
    if (category !== undefined) {
      if (!menuCategories.includes(category)) {
        return res.status(400).send({ message: "Invalid category" });
      }
      updates.category = category;
    }
    if (description !== undefined) {
      if (typeof description !== "string" || !description.trim()) {
        return res.status(400).send({ message: "Invalid description" });
      }
      updates.description = description.trim();
    }
    if (price !== undefined) {
      if (typeof price !== "number" || !Number.isFinite(price) || price <= 0) {
        return res
          .status(400)
          .send({ message: "Price must be a number greater than 0" });
      }
      updates.price = price;
    }
    if (location !== undefined) {
      if (typeof location !== "string" || !location.trim()) {
        return res.status(400).send({ message: "Invalid location" });
      }
      updates.location = location.trim();
    }
    if (images !== undefined) {
      if (
        !Array.isArray(images) ||
        images.length === 0 ||
        images.some((url) => typeof url !== "string" || !url.trim())
      ) {
        return res
          .status(400)
          .send({ message: "At least one image is required" });
      }
      updates.images = images;
    }

    if (Object.keys(updates).length === 0) {
      return res.status(400).send({ message: "Nothing to update" });
    }

    const result = await collections.menuItems.updateOne(
      { _id: new ObjectId(id) },
      { $set: updates },
    );
    res.send(result);
  } catch (err) {
    console.error("Update menu item failed:", err);
    res
      .status(500)
      .send({ message: "Could not update menu item. Please try again." });
  }
});

// Vendor only: pause or resume own published item.
// Pending/rejected items can't be toggled by the vendor.
app.patch(
  "/menu-items/:id/status",
  verifyToken,
  verifyVendor,
  async (req, res) => {
    try {
      const { id } = req.params;
      if (!ObjectId.isValid(id)) {
        return res.status(400).send({ message: "Invalid item id" });
      }

      const { status } = req.body ?? {};
      if (!["approved", "inactive"].includes(status)) {
        return res.status(400).send({ message: "Invalid status" });
      }

      const item = await collections.menuItems.findOne({
        _id: new ObjectId(id),
      });
      if (!item) {
        return res.status(404).send({ message: "Menu item not found" });
      }
      if (item.vendorId !== req.user._id.toString()) {
        return res.status(403).send({ message: "Forbidden" });
      }
      if (!["approved", "inactive"].includes(item.status)) {
        return res
          .status(400)
          .send({ message: "Only published items can be paused or resumed" });
      }

      const result = await collections.menuItems.updateOne(
        { _id: new ObjectId(id) },
        { $set: { status } },
      );
      res.send(result);
    } catch (err) {
      console.error("Update menu item status failed:", err);
      res
        .status(500)
        .send({ message: "Could not update item status. Please try again." });
    }
  },
);

// Vendor only: delete own menu item.
app.delete("/menu-items/:id", verifyToken, verifyVendor, async (req, res) => {
  try {
    const { id } = req.params;
    if (!ObjectId.isValid(id)) {
      return res.status(400).send({ message: "Invalid item id" });
    }

    const item = await collections.menuItems.findOne({ _id: new ObjectId(id) });
    if (!item) {
      return res.status(404).send({ message: "Menu item not found" });
    }
    if (item.vendorId !== req.user._id.toString()) {
      return res.status(403).send({ message: "Forbidden" });
    }

    const result = await collections.menuItems.deleteOne({
      _id: new ObjectId(id),
    });
    res.send(result);
  } catch (err) {
    console.error("Delete menu item failed:", err);
    res
      .status(500)
      .send({ message: "Could not delete menu item. Please try again." });
  }
});

// Admin only: all menu items for review, with search and
// status/category filters.
app.get("/admin/menu-items", verifyToken, verifyAdmin, async (req, res) => {
  try {
    const { status, category } = req.query;
    if (
      status &&
      !["pending", "approved", "rejected", "inactive"].includes(status)
    ) {
      return res.status(400).send({ message: "Invalid status" });
    }

    const query = {};
    if (status) query.status = status;
    if (category) query.category = category;
    if (req.query.search) {
      query.itemName = {
        $regex: escapeRegExp(req.query.search),
        $options: "i",
      };
    }

    const cursor = collections.menuItems.find(query).sort({ createdAt: -1 });
    const items = await cursor.toArray();
    res.send(
      await withVendorInfo(items.map((item) => itemWithRating(item))),
    );
  } catch (err) {
    console.error("Get admin menu items failed:", err);
    res
      .status(500)
      .send({ message: "Could not load menu items. Please try again." });
  }
});

// Admin only: change any item's status. Approving checks the
// vendor's free plan limit before publishing a fourth active item.
app.patch(
  "/admin/menu-items/:id/status",
  verifyToken,
  verifyAdmin,
  async (req, res) => {
    try {
      const { id } = req.params;
      if (!ObjectId.isValid(id)) {
        return res.status(400).send({ message: "Invalid item id" });
      }

      const { status } = req.body ?? {};
      if (!["pending", "approved", "rejected", "inactive"].includes(status)) {
        return res.status(400).send({ message: "Invalid status" });
      }

      const item = await collections.menuItems.findOne({
        _id: new ObjectId(id),
      });
      if (!item) {
        return res.status(404).send({ message: "Menu item not found" });
      }

      if (status === "approved" && item.status !== "approved") {
        const vendor = await collections.users.findOne({
          _id: new ObjectId(item.vendorId),
        });
        if (vendor && !isPremiumActive(vendor)) {
          const approvedCount = await collections.menuItems.countDocuments({
            vendorId: item.vendorId,
            status: "approved",
            _id: { $ne: item._id },
          });
          if (approvedCount >= 3) {
            return res.status(403).send({
              message:
                "This vendor is on the free plan and already has 3 active items.",
            });
          }
        }
      }

      const result = await collections.menuItems.updateOne(
        { _id: new ObjectId(id) },
        { $set: { status } },
      );
      res.send(result);
    } catch (err) {
      console.error("Update menu item status failed:", err);
      res
        .status(500)
        .send({ message: "Could not update this item. Please try again." });
    }
  },
);

// Admin only: delete any menu item.
app.delete(
  "/admin/menu-items/:id",
  verifyToken,
  verifyAdmin,
  async (req, res) => {
    try {
      const { id } = req.params;
      if (!ObjectId.isValid(id)) {
        return res.status(400).send({ message: "Invalid item id" });
      }

      const result = await collections.menuItems.deleteOne({
        _id: new ObjectId(id),
      });
      if (result.deletedCount === 0) {
        return res.status(404).send({ message: "Menu item not found" });
      }
      res.send(result);
    } catch (err) {
      console.error("Delete menu item failed:", err);
      res
        .status(500)
        .send({ message: "Could not delete this item. Please try again." });
    }
  },
);

// orders related apis

// Customer only: place an order for an approved item. Customer and
// vendor ids come from the token and the item itself, never the body.
app.post("/orders", verifyToken, verifyCustomer, async (req, res) => {
  try {
    const { itemId, deliveryDate, deliveryAddress, message } = req.body ?? {};

    if (!itemId || !ObjectId.isValid(itemId)) {
      return res.status(400).send({ message: "Invalid item id" });
    }
    if (!deliveryDate || Number.isNaN(new Date(deliveryDate).getTime())) {
      return res
        .status(400)
        .send({ message: "A valid delivery date is required" });
    }
    const delivery = new Date(deliveryDate);
    const today = new Date();
    today.setHours(0, 0, 0, 0);
    if (delivery < today) {
      return res
        .status(400)
        .send({ message: "Delivery date cannot be in the past" });
    }
    if (typeof deliveryAddress !== "string" || !deliveryAddress.trim()) {
      return res.status(400).send({ message: "Delivery address is required" });
    }
    if (message !== undefined && typeof message !== "string") {
      return res.status(400).send({ message: "Invalid message" });
    }

    const item = await collections.menuItems.findOne({
      _id: new ObjectId(itemId),
    });
    if (!item || item.status !== "approved") {
      return res.status(404).send({ message: "Menu item not found" });
    }

    const customerId = req.user._id.toString();
    if (item.vendorId === customerId) {
      return res
        .status(403)
        .send({ message: "You cannot order your own item" });
    }

    const duplicate = await collections.orders.findOne({
      customerId,
      itemId,
      deliveryDate: delivery.toISOString(),
      status: { $in: ["pending", "accepted"] },
    });
    if (duplicate) {
      return res.status(409).send({
        message: "You already have an active order for this item on this date.",
      });
    }

    const order = {
      itemId,
      vendorId: item.vendorId,
      customerId,
      deliveryDate: delivery.toISOString(),
      deliveryAddress: deliveryAddress.trim(),
      message: message?.trim() ?? "",
      status: "pending",
      createdAt: new Date(),
    };

    const result = await collections.orders.insertOne(order);
    res.send(result);
  } catch (err) {
    console.error("Create order failed:", err);
    res
      .status(500)
      .send({ message: "Could not place this order. Please try again." });
  }
});

async function withOrderDetails(orders) {
  const itemCache = new Map();
  const userCache = new Map();

  const getUser = async (id) => {
    if (!userCache.has(id)) {
      let user = null;
      if (ObjectId.isValid(id)) {
        const found = await collections.users.findOne(
          { _id: new ObjectId(id) },
          { projection: { name: 1, email: 1, image: 1, businessName: 1 } },
        );
        if (found) {
          user = {
            name: found.name,
            email: found.email,
            image: found.image,
            businessName: found.businessName,
          };
        }
      }
      userCache.set(id, user);
    }
    return userCache.get(id);
  };

  return Promise.all(
    orders.map(async (order) => {
      if (!itemCache.has(order.itemId)) {
        let item = null;
        if (ObjectId.isValid(order.itemId)) {
          const found = await collections.menuItems.findOne(
            { _id: new ObjectId(order.itemId) },
            { projection: { itemName: 1, images: 1, price: 1, category: 1 } },
          );
          if (found) {
            item = {
              itemName: found.itemName,
              images: found.images,
              price: found.price,
              category: found.category,
            };
          }
        }
        itemCache.set(order.itemId, item);
      }

      return {
        ...order,
        item: itemCache.get(order.itemId),
        vendor: await getUser(order.vendorId),
        customer: await getUser(order.customerId),
      };
    }),
  );
}

// Logged-in users see only their own orders: customers see orders
// they placed, vendors see orders placed to them, admins see all.
app.get("/orders", verifyToken, async (req, res) => {
  try {
    const { status } = req.query;
    if (
      status &&
      !["pending", "accepted", "rejected", "cancelled"].includes(status)
    ) {
      return res.status(400).send({ message: "Invalid status" });
    }

    const query = {};
    if (req.user.role === "customer") {
      query.customerId = req.user._id.toString();
    } else if (req.user.role === "vendor") {
      query.vendorId = req.user._id.toString();
    }
    if (status) query.status = status;

    const cursor = collections.orders.find(query).sort({ createdAt: -1 });
    const orders = await cursor.toArray();
    res.send(await withOrderDetails(orders));
  } catch (err) {
    console.error("Get orders failed:", err);
    res
      .status(500)
      .send({ message: "Could not load orders. Please try again." });
  }
});

// Status changes by role: customers can only cancel a pending order,
// vendors can only accept/reject a pending order of theirs.
app.patch("/orders/:id/status", verifyToken, async (req, res) => {
  try {
    const { id } = req.params;
    if (!ObjectId.isValid(id)) {
      return res.status(400).send({ message: "Invalid order id" });
    }

    const { status } = req.body ?? {};
    if (!["pending", "accepted", "rejected", "cancelled"].includes(status)) {
      return res.status(400).send({ message: "Invalid status" });
    }

    const order = await collections.orders.findOne({ _id: new ObjectId(id) });
    if (!order) {
      return res.status(404).send({ message: "Order not found" });
    }

    const userId = req.user._id.toString();

    if (req.user.role === "customer") {
      if (order.customerId !== userId) {
        return res.status(403).send({ message: "Forbidden" });
      }
      if (status !== "cancelled") {
        return res
          .status(400)
          .send({ message: "Customers can only cancel their order" });
      }
      if (order.status !== "pending") {
        return res
          .status(400)
          .send({ message: "Only pending orders can be cancelled" });
      }
    } else if (req.user.role === "vendor") {
      if (order.vendorId !== userId) {
        return res.status(403).send({ message: "Forbidden" });
      }
      if (!["accepted", "rejected"].includes(status)) {
        return res
          .status(400)
          .send({ message: "Vendors can only accept or reject an order" });
      }
      if (order.status !== "pending") {
        return res
          .status(400)
          .send({ message: "This order was already handled" });
      }
    } else {
      return res.status(403).send({ message: "Forbidden" });
    }

    const result = await collections.orders.updateOne(
      { _id: new ObjectId(id) },
      { $set: { status } },
    );
    res.send(result);
  } catch (err) {
    console.error("Update order status failed:", err);
    res
      .status(500)
      .send({ message: "Could not update this order. Please try again." });
  }
});

// dashboard overview stats

app.get(
  "/dashboard/customer-stats",
  verifyToken,
  verifyCustomer,
  async (req, res) => {
    try {
      const customerId = req.user._id.toString();
      const statuses = ["pending", "accepted", "rejected", "cancelled"];
      const ordersByStatus = {};

      for (const status of statuses) {
        ordersByStatus[status] = await collections.orders.countDocuments({
          customerId,
          status,
        });
      }

      const total = Object.values(ordersByStatus).reduce(
        (sum, n) => sum + n,
        0,
      );
      res.send({ total, ...ordersByStatus, ordersByStatus });
    } catch (err) {
      console.error("Get customer stats failed:", err);
      res
        .status(500)
        .send({ message: "Could not load your stats. Please try again." });
    }
  },
);

app.get(
  "/dashboard/vendor-stats",
  verifyToken,
  verifyVendor,
  async (req, res) => {
    try {
      const vendorId = req.user._id.toString();

      const itemStatuses = ["pending", "approved", "rejected", "inactive"];
      const itemsByStatus = {};
      for (const status of itemStatuses) {
        itemsByStatus[status] = await collections.menuItems.countDocuments({
          vendorId,
          status,
        });
      }

      const orderStatuses = ["pending", "accepted", "rejected", "cancelled"];
      const ordersByStatus = {};
      for (const status of orderStatuses) {
        ordersByStatus[status] = await collections.orders.countDocuments({
          vendorId,
          status,
        });
      }

      const totalMenuItems = Object.values(itemsByStatus).reduce(
        (sum, n) => sum + n,
        0,
      );
      const totalOrders = Object.values(ordersByStatus).reduce(
        (sum, n) => sum + n,
        0,
      );

      res.send({
        totalMenuItems,
        activeMenuItems: itemsByStatus.approved,
        pendingOrders: ordersByStatus.pending,
        acceptedOrders: ordersByStatus.accepted,
        rejectedOrders: ordersByStatus.rejected,
        totalOrders,
        subscriptionPlan: req.user.subscriptionPlan ?? "free",
        subscriptionExpiresAt: req.user.subscriptionExpiresAt ?? null,
        itemsByStatus,
        ordersByStatus,
      });
    } catch (err) {
      console.error("Get vendor stats failed:", err);
      res
        .status(500)
        .send({ message: "Could not load your stats. Please try again." });
    }
  },
);

app.get(
  "/dashboard/admin-stats",
  verifyToken,
  verifyAdmin,
  async (req, res) => {
    try {
      const itemStatuses = ["pending", "approved", "rejected", "inactive"];
      const itemsByStatus = {};
      for (const status of itemStatuses) {
        itemsByStatus[status] = await collections.menuItems.countDocuments({
          status,
        });
      }

      const [
        totalUsers,
        totalVendors,
        totalCustomers,
        totalAdmins,
        totalMenuItems,
        totalTransactions,
        premiumSubscribers,
      ] = await Promise.all([
        collections.users.countDocuments({}),
        collections.users.countDocuments({ role: "vendor" }),
        collections.users.countDocuments({ role: "customer" }),
        collections.users.countDocuments({ role: "admin" }),
        collections.menuItems.countDocuments({}),
        collections.transactions.countDocuments({}),
        // Only vendors whose premium period is still running count here.
        collections.users.countDocuments({
          role: "vendor",
          subscriptionPlan: "premium",
          subscriptionExpiresAt: { $gt: new Date() },
        }),
      ]);

      res.send({
        totalUsers,
        totalVendors,
        totalCustomers,
        totalAdmins,
        totalMenuItems,
        pendingMenuItems: itemsByStatus.pending,
        totalTransactions,
        premiumSubscribers,
        itemsByStatus,
      });
    } catch (err) {
      console.error("Get admin stats failed:", err);
      res
        .status(500)
        .send({ message: "Could not load stats. Please try again." });
    }
  },
);

// payments related apis

// Vendor only: the signed-in vendor's own payment history,
// shown on their subscription page.
app.get(
  "/payments/my-transactions",
  verifyToken,
  verifyVendor,
  async (req, res) => {
    try {
      const cursor = collections.transactions
        .find({ vendorId: req.user._id.toString() })
        .sort({ createdAt: -1 });
      const transactions = await cursor.toArray();
      res.send(transactions);
    } catch (err) {
      console.error("Get my transactions failed:", err);
      res.status(500).send({
        message: "Could not load your payment history. Please try again.",
      });
    }
  },
);

// Vendor only: verify a finished checkout with Stripe and activate
// Premium. The success page calls this as a safety net — Stripe's own
// record is retrieved server-side, so it stays trustworthy even when
// a webhook is delayed or can't reach a local server.
app.post(
  "/payments/checkout-verify",
  verifyToken,
  verifyVendor,
  async (req, res) => {
    try {
      if (!stripe) {
        return res
          .status(500)
          .send({ message: "Stripe is not configured on the server." });
      }

      const { sessionId } = req.body ?? {};
      if (!sessionId || typeof sessionId !== "string") {
        return res.status(400).send({ message: "Session id is required" });
      }

      let checkoutSession;
      try {
        checkoutSession = await stripe.checkout.sessions.retrieve(sessionId);
      } catch {
        return res
          .status(400)
          .send({ message: "Could not verify this payment session" });
      }

      if (checkoutSession.payment_status !== "paid") {
        return res
          .status(400)
          .send({ message: "This payment is not completed yet" });
      }
      if (checkoutSession.metadata?.vendorId !== req.user._id.toString()) {
        return res.status(403).send({ message: "Forbidden" });
      }

      const created = await activatePremiumFromCheckout(checkoutSession);
      res.send({ success: true, alreadyProcessed: !created });
    } catch (err) {
      console.error("Checkout verify failed:", err);
      res
        .status(500)
        .send({ message: "Could not verify this payment. Please try again." });
    }
  },
);

// Vendor only: start a Premium checkout. The vendor id comes from
// the token, so nobody can create a session for another vendor.
app.post(
  "/payments/create-checkout-session",
  verifyToken,
  verifyVendor,
  async (req, res) => {
    try {
      if (!stripe) {
        return res.status(500).send({
          message: "Premium checkout is not configured on the server.",
        });
      }

      if (isPremiumActive(req.user)) {
        return res.status(400).send({
          message: "You already have an active Premium subscription.",
        });
      }

      const checkoutSession = await stripe.checkout.sessions.create({
        mode: "payment",
        // Use the configured price when there is one, otherwise
        // build the one-time Premium price on the fly.
        line_items: [
          process.env.STRIPE_PREMIUM_PRICE_ID
            ? {
                price: process.env.STRIPE_PREMIUM_PRICE_ID,
                quantity: 1,
              }
            : {
                price_data: {
                  currency: "usd",
                  product_data: { name: "PizzaHub Premium" },
                  unit_amount: 999,
                },
                quantity: 1,
              },
        ],
        customer_email: req.user.email,
        metadata: { vendorId: req.user._id.toString() },
        success_url: `${clientUrl}/payment/success?session_id={CHECKOUT_SESSION_ID}`,
        cancel_url: `${clientUrl}/payment/cancel`,
      });

      res.send({ url: checkoutSession.url });
    } catch (err) {
      console.error("Create checkout session failed:", err);
      res.status(500).send({
        message: "Could not start checkout. Please try again.",
      });
    }
  },
);

// Admin only: all subscription transactions, newest first.
app.get("/transactions", verifyToken, verifyAdmin, async (req, res) => {
  try {
    const cursor = collections.transactions.find({}).sort({ createdAt: -1 });
    const transactions = await cursor.toArray();
    res.send(await withVendorInfo(transactions));
  } catch (err) {
    console.error("Get transactions failed:", err);
    res.status(500).send({
      message: "Could not load transactions. Please try again.",
    });
  }
});

// On Vercel the exported app is invoked per request, so only
// bind a port when running outside Vercel (local / Render etc).
if (process.env.VERCEL !== "1") {
  app.listen(port, () => {
    console.log(`PizzaHub server is running on port ${port}`);
  });
}

export { verifyToken, verifyCustomer, verifyVendor, verifyAdmin };

export default app;
