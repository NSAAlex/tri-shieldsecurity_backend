
const express = require("express");
const cors = require("cors");
const multer = require("multer");
const Joi = require("joi");
const mongoose = require("mongoose");

require("dotenv").config();

const app = express();

app.use(cors());
app.use(express.static("public"));
app.use(express.json());




const storage = multer.diskStorage({
  destination: (req, file, cb) => {
    cb(null, "./public/images/");
  },
  filename: (req, file, cb) => {
    cb(null, file.originalname);
  }
});

const upload = multer({ storage: storage });


// MONGODB SCHEMA

const threatsSchema = new mongoose.Schema({
  name: String,
  img_name: {
    type: String,
    default: "images/threat-malware.png"
  },
  severity: String,
  category: String,
  common_target: String,
  description: String,
  how_it_works: String,
  how_we_defend: String
});

const Threat = mongoose.model("Threat", threatsSchema);


// PROJECT PART 12: JOI VALIDATION

const threatSchema = Joi.object({
  name: Joi.string().trim().min(3).max(60).required(),

  severity: Joi.string()
    .valid("Low", "Medium", "High", "Critical")
    .required(),

  category: Joi.string().trim().min(3).max(60).required(),

  common_target: Joi.string().trim().min(3).max(100).required(),

  description: Joi.string().trim().min(10).max(300).required(),

  how_it_works: Joi.string().trim().min(10).max(1000).required(),

  how_we_defend: Joi.string().trim().min(10).max(1000).required()
});




const threatIdSchema = Joi.string()
  .hex()
  .length(24)
  .required();


// GET ALL CYBERSECURITY THREATS

app.get("/api/threats", async (req, res) => {
  try {
    const threats = await Threat.find();

    return res.status(200).json(threats);

  } catch (error) {
    console.error("GET error:", error.message);

    return res.status(500).json({
      success: false,
      message: "Unable to retrieve threats."
    });
  }
});


// GET AN INDIVIDUAL CYBERSECURITY THREAT

app.get("/api/threats/:id", async (req, res) => {
  const { error } = threatIdSchema.validate(req.params.id);

  if (error) {
    return res.status(400).json({
      success: false,
      message: "Invalid threat ID."
    });
  }

  try {
    const threat = await Threat.findById(req.params.id);

    if (!threat) {
      return res.status(404).json({
        success: false,
        message: "Threat not found."
      });
    }

    return res.status(200).json(threat);

  } catch (error) {
    console.error("GET error:", error.message);

    return res.status(500).json({
      success: false,
      message: "Unable to retrieve threat."
    });
  }
});


// PROJECT PART 12: ADD A CYBERSECURITY THREAT

app.post("/api/threats", async (req, res) => {
  const { error, value } = threatSchema.validate(req.body, {
    abortEarly: false
  });

  if (error) {
    return res.status(400).json({
      success: false,
      message: "Please correct the validation errors.",
      errors: error.details.map((detail) => detail.message)
    });
  }

  try {
    const newThreat = new Threat({
      ...value,
      img_name: "images/threat-malware.png"
    });

    const savedThreat = await newThreat.save();

    return res.status(201).json({
      success: true,
      message: "Cybersecurity threat added successfully!",
      threat: savedThreat
    });

  } catch (error) {
    console.error("POST error:", error.message);

    return res.status(500).json({
      success: false,
      message: "Unable to add threat."
    });
  }
});


// PROJECT PART 13: EDIT A CYBERSECURITY THREAT

app.put("/api/threats/:id", async (req, res) => {
  const idValidation = threatIdSchema.validate(req.params.id);

  if (idValidation.error) {
    return res.status(400).json({
      success: false,
      message: "Invalid threat ID."
    });
  }

  const { error, value } = threatSchema.validate(req.body, {
    abortEarly: false
  });

  if (error) {
    return res.status(400).json({
      success: false,
      message: "Please correct the validation errors.",
      errors: error.details.map((detail) => detail.message)
    });
  }

  try {
    const updatedThreat = await Threat.findByIdAndUpdate(
      req.params.id,
      value,
      {
        new: true,
        runValidators: true
      }
    );

    if (!updatedThreat) {
      return res.status(404).json({
        success: false,
        message: "Threat not found."
      });
    }

    return res.status(200).json({
      success: true,
      message: "Threat updated successfully!",
      threat: updatedThreat
    });

  } catch (error) {
    console.error("PUT error:", error.message);

    return res.status(500).json({
      success: false,
      message: "Unable to update threat."
    });
  }
});


// PROJECT PART 13: DELETE A CYBERSECURITY THREAT

app.delete("/api/threats/:id", async (req, res) => {
  const { error } = threatIdSchema.validate(req.params.id);

  if (error) {
    return res.status(400).json({
      success: false,
      message: "Invalid threat ID."
    });
  }

  try {
    const deletedThreat = await Threat.findByIdAndDelete(
      req.params.id
    );

    if (!deletedThreat) {
      return res.status(404).json({
        success: false,
        message: "Threat not found."
      });
    }

    return res.status(200).json({
      success: true,
      message: "Threat deleted successfully!"
    });

  } catch (error) {
    console.error("DELETE error:", error.message);

    return res.status(500).json({
      success: false,
      message: "Unable to delete threat."
    });
  }
});


// CONNECT TO MONGODB AND START SERVER

const PORT = process.env.PORT || 3000;

mongoose
  .connect(process.env.MONGODB_URI)
  .then(() => {
    console.log("Connected to MongoDB");

    app.listen(PORT, () => {
      console.log(`Server is running on port ${PORT}`);
    });
  })
  .catch((error) => {
    console.error("Couldn't connect to MongoDB:", error.message);
    process.exit(1);
  });
