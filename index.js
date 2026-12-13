import express from "express"
import cors from "cors"
import "dotenv/config"
import { MongoClient } from "mongodb"

const app = express()
const port = process.env.PORT || 5000
const clientUrl = process.env.CLIENT_URL || "http://localhost:3000"

// middleware
app.use(cors({ origin: clientUrl }))
app.use(express.json())

// Better Auth stores its user in the singular "user" collection.
// Business collections follow the same naming idea.
export const collections = {}

export async function connectToMongoDB() {
    if (!process.env.MONGODB_URI) {
        console.warn("MONGODB_URI is not set — health route works, DB routes will not.")
        return null
    }
    const client = new MongoClient(process.env.MONGODB_URI)
    try {
        await client.connect()
        console.log("You successfully connected to MongoDB!")
        return client
    } catch (err) {
        console.error("Failed to connect to MongoDB:", err.message)
        return null
    }
}

const connectedClient = await connectToMongoDB()
let database = null
if (connectedClient) {
    database = connectedClient.db("pizzahubdb")
    collections.users = database.collection("user")
    collections.menuItems = database.collection("menuItems")
    collections.orders = database.collection("orders")
    collections.transactions = database.collection("transactions")
}

app.get("/", (req, res) => {
    res.send("PizzaHub server is running")
})

app.get("/health", (req, res) => {
    res.send({
        status: "ok",
        database: database ? "connected" : "not connected",
    })
})

app.listen(port, () => {
    console.log(`PizzaHub server is running on port ${port}`)
})

export default app
