
const express = require("express");
const cors = require("cors");
const multer = require("multer");
const Joi = require("joi");
const mongoose = require("mongoose");
const path = require("path");
const fs = require("fs");
const crypto = require("crypto");

require("dotenv").config();

const app = express();

app.use(cors());
app.use(express.static("public"));
app.use(express.json());


// IMAGE UPLOAD CONFIGURATION

const imageDirectory = path.join(__dirname, "public", "images");

fs.mkdirSync(imageDirectory, { recursive: true });

const imageTypes = {
  "image/jpeg": ".jpg",
  "image/png": ".png",
  "image/webp": ".webp",
  "image/gif": ".gif"
};

const storage = multer.diskStorage({
  destination: (req, file, cb) => {
    cb(null, imageDirectory);
  },

  filename: (req, file, cb) => {
    const uniqueName =
      "upload-" + crypto.randomUUID() + imageTypes[file.mimetype];

    cb(null, uniqueName);
  }
});

const upload = multer({
  storage: storage,

  limits: {
    fileSize: 5 * 1024 * 1024
  },

  fileFilter: (req, file, cb) => {
    if (!Object.hasOwn(imageTypes, file.mimetype)) {
      return cb(
        new Error("Only JPG, PNG, WEBP and GIF images are allowed.")
      );
    }

    cb(null, true);
  }
});


// REMOVE UNUSED UPLOADED IMAGES

const removeUploadedImage = async (imageName) => {
  if (!imageName) {
    return;
  }

  const filename = path.basename(imageName);

  // Protect the original eight threat images.
  if (!filename.startsWith("upload-")) {
    return;
  }

  try {
    await fs.promises.unlink(
      path.join(imageDirectory, filename)
    );
  } catch (error) {
    if (error.code !== "ENOENT") {
      console.error("Image cleanup error:", error.message);
    }
  }
};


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


// VALIDATE MONGODB ID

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


// PROJECT FINAL: ADD A THREAT WITH AN IMAGE

app.post(
  "/api/threats",
  upload.single("img"),
  async (req, res) => {

    const { error, value } = threatSchema.validate(req.body, {
      abortEarly: false
    });

    if (error) {
      await removeUploadedImage(req.file?.filename);

      return res.status(400).json({
        success: false,
        message: "Please correct the validation errors.",
        errors: error.details.map((detail) => detail.message)
      });
    }

    try {
      const newThreat = new Threat({
        ...value,

        img_name: req.file
          ? `images/${req.file.filename}`
          : "images/threat-malware.png"
      });

      const savedThreat = await newThreat.save();

      return res.status(201).json({
        success: true,
        message: "Cybersecurity threat added successfully!",
        threat: savedThreat
      });

    } catch (error) {
      await removeUploadedImage(req.file?.filename);

      console.error("POST error:", error.message);

      return res.status(500).json({
        success: false,
        message: "Unable to add threat."
      });
    }
  }
);


// PROJECT FINAL: EDIT A THREAT AND ITS IMAGE

app.put(
  "/api/threats/:id",
  upload.single("img"),
  async (req, res) => {

    const idValidation = threatIdSchema.validate(req.params.id);

    if (idValidation.error) {
      await removeUploadedImage(req.file?.filename);

      return res.status(400).json({
        success: false,
        message: "Invalid threat ID."
      });
    }

    const { error, value } = threatSchema.validate(req.body, {
      abortEarly: false
    });

    if (error) {
      await removeUploadedImage(req.file?.filename);

      return res.status(400).json({
        success: false,
        message: "Please correct the validation errors.",
        errors: error.details.map((detail) => detail.message)
      });
    }

    try {
      const existingThreat = await Threat.findById(req.params.id);

      if (!existingThreat) {
        await removeUploadedImage(req.file?.filename);

        return res.status(404).json({
          success: false,
          message: "Threat not found."
        });
      }

      const updatedData = {
        ...value
      };

      // Only replace the image if a new image was uploaded.
      if (req.file) {
        updatedData.img_name = `images/${req.file.filename}`;
      }

      const updatedThreat = await Threat.findByIdAndUpdate(
        req.params.id,
        updatedData,
        {
          new: true,
          runValidators: true
        }
      );

      if (!updatedThreat) {
        await removeUploadedImage(req.file?.filename);

        return res.status(404).json({
          success: false,
          message: "Threat not found."
        });
      }

      // Remove the previous uploaded image when replaced.
      if (req.file) {
        await removeUploadedImage(existingThreat.img_name);
      }

      return res.status(200).json({
        success: true,
        message: "Threat updated successfully!",
        threat: updatedThreat
      });

    } catch (error) {
      await removeUploadedImage(req.file?.filename);

      console.error("PUT error:", error.message);

      return res.status(500).json({
        success: false,
        message: "Unable to update threat."
      });
    }
  }
);


// PROJECT FINAL: DELETE A CYBERSECURITY THREAT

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

    // Delete uploaded images but preserve original images.
    await removeUploadedImage(deletedThreat.img_name);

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


// IMAGE UPLOAD ERROR HANDLING

app.use((error, req, res, next) => {
  if (error instanceof multer.MulterError) {
    const message =
      error.code === "LIMIT_FILE_SIZE"
        ? "Your image must be smaller than 5 MB."
        : error.message;

    return res.status(400).json({
      success: false,
      message: message,
      errors: [message]
    });
  }

  if (
    error.message ===
    "Only JPG, PNG, WEBP and GIF images are allowed."
  ) {
    return res.status(400).json({
      success: false,
      message: error.message,
      errors: [error.message]
    });
  }

  console.error("Server error:", error.message);

  return res.status(500).json({
    success: false,
    message: "An unexpected server error occurred."
  });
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
