import express from "express";
import { router as apiRouter } from "./api/routes.js";

const app = express();
const PORT = Number(process.env.PORT ?? 3001);

app.use(express.json());

app.get("/health", (_req, res) => {
  res.json({ status: "ok", service: "mortal-backend", phase: 1 });
});

app.use("/api", apiRouter);

app.listen(PORT, () => {
  console.log(`mortal-backend listening on port ${PORT}`);
});
